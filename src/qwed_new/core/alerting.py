"""
Alerting Module for QWED.
Sends security alerts via Slack, email, or other channels.

Features:
- Slack webhook integration
- Email alerts (SMTP)
- Alert throttling/deduplication
- Severity-based routing
"""

import os
import logging
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Any, Dict, Optional, Tuple
from datetime import datetime, timedelta, timezone

try:
    import requests
except ImportError:
    requests = None

logger = logging.getLogger(__name__)


#: Bound for every SMTP phase (connect, TLS, auth, delivery). The leak sink
#: notifies inline per match — an unbounded stall would hold later
#: revocations behind one wedged delivery (Greptile P1 on #380).
_SMTP_TIMEOUT_SECONDS = 10


class AlertManager:
    """
    Manages security alerts and notifications.
    """
    
    def __init__(self):
        # Configuration (should be in environment variables)
        self.slack_webhook_url = os.getenv("SLACK_WEBHOOK_URL")
        # SSRF guard (#423): fail the misconfiguration at construction so
        # a metadata/loopback webhook can never be posted to. Soft-fail
        # (warn + disable) matches this class's existing style for missing
        # credentials — see _send_email below.
        if self.slack_webhook_url is not None:
            try:
                from qwed_new.core.url_guard import validate_fetch_url
                validate_fetch_url(self.slack_webhook_url)
            except ValueError as e:
                logger.warning("Ignoring unsafe SLACK_WEBHOOK_URL: %s", e)
                self.slack_webhook_url = None
        self.smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com")
        self.smtp_port = int(os.getenv("SMTP_PORT", "587"))
        self.smtp_user = os.getenv("SMTP_USER")
        self.smtp_password = os.getenv("SMTP_PASSWORD")
        # No default: an alert names organisations and keys of this deployment,
        # so only its operator can say who may read it.
        self.alert_email_to = os.getenv("ALERT_EMAIL_TO", "").strip()
        
        # Alert throttling (prevent spam)
        self.recent_alerts: Dict[Tuple[Any, ...], datetime] = {}  # alert_key -> when delivered
        self.throttle_minutes = 15  # Don't repeat same alert within 15 min
    
    def send_alert(
        self,
        title: str,
        message: str,
        severity: str = "medium",
        organization_id: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Send security alert via configured channels.

        The same alert is not sent again within ``throttle_minutes`` of its
        delivery. One with another message is another alert, and one that no
        channel delivered may be sent again at once.
        
        Args:
            title: Alert title
            message: Alert message
            severity: low, medium, high, critical
            organization_id: Affected organization
            details: Additional context

        Returns:
            True if a channel delivered the alert, now or (for a repeat)
            within the last ``throttle_minutes``. After False the caller may
            try again.
        """
        # Check throttling
        alert_key = (title, organization_id, severity, message)
        if self._is_throttled(alert_key):
            logger.info(f"Alert throttled: {title}")
            return True
        
        # Format alert
        alert_data = {
            "title": title,
            "message": message,
            "severity": severity.upper(),
            "organization_id": organization_id,
            "timestamp": datetime.utcnow().isoformat(),
            "details": details or {}
        }
        
        # Send via all configured channels
        delivered = []
        if severity in ["medium", "high", "critical"]:
            delivered.append(self._send_slack(alert_data))
        if severity in ["high", "critical"]:
            delivered.append(self._send_email(alert_data))

        if not any(delivered):
            logger.warning(f"Alert not delivered by any channel: {title} (severity: {severity})")
            return False

        # Track alert
        self.recent_alerts[alert_key] = datetime.now(timezone.utc)
        logger.info(f"Alert sent: {title} (severity: {severity})")
        return True
    
    def send_owner_email(self, recipient: str, subject: str, body: str) -> None:
        """Send a one-off email to an explicit recipient. Raises on failure.

        Unlike send_alert this is never throttled: each call is a distinct,
        already-verified event (e.g. a key auto-revocation). Callers decide
        failure policy — revocation must never depend on delivery.
        """
        if not recipient or "@" not in recipient:
            raise ValueError("owner notification requires a valid recipient email")
        if not self.smtp_user or not self.smtp_password:
            raise RuntimeError("Email not configured (SMTP credentials missing)")

        msg = MIMEMultipart('alternative')
        msg['Subject'] = f"[QWED Security] {subject}"
        msg['From'] = self.smtp_user
        msg['To'] = recipient
        msg.attach(MIMEText(
            body + "\n\n--\nThis is an automated security alert from QWED.\nDo not reply to this email.\n",
            'plain',
        ))

        with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=_SMTP_TIMEOUT_SECONDS) as server:
            server.starttls()
            server.login(self.smtp_user, self.smtp_password)
            server.send_message(msg)
        logger.info("Owner notification sent to %s", recipient)

    def _is_throttled(self, alert_key: Tuple[Any, ...]) -> bool:
        """Check if alert should be throttled. Forgets every alert that is
        older than that, so the record does not grow with each new message."""
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=self.throttle_minutes)
        for key, delivered_at in self.recent_alerts.copy().items():
            if delivered_at <= cutoff:
                self.recent_alerts.pop(key, None)
        return alert_key in self.recent_alerts
    
    def _send_slack(self, alert_data: Dict[str, Any]) -> bool:
        """Send alert to Slack via webhook. Whether Slack took it."""
        if not self.slack_webhook_url or not requests:
            logger.warning("Slack webhook not configured or requests library missing")
            return False
        
        # Format Slack message
        severity_emoji = {
            "LOW": ":information_source:",
            "MEDIUM": ":warning:",
            "HIGH": ":rotating_light:",
            "CRITICAL": ":fire:"
        }
        
        emoji = severity_emoji.get(alert_data["severity"], ":bell:")
        
        slack_message = {
            "text": f"{emoji} *Security Alert: {alert_data['title']}*",
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"{emoji} {alert_data['title']}"
                    }
                },
                {
                    "type": "section",
                    "fields": [
                        {
                            "type": "mrkdwn",
                            "text": f"*Severity:*\n{alert_data['severity']}"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Org ID:*\n{alert_data['organization_id'] or 'N/A'}"
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Time:*\n{alert_data['timestamp']}"
                        }
                    ]
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*Message:*\n{alert_data['message']}"
                    }
                }
            ]
        }
        
        # Add details if present
        if alert_data["details"]:
            details_text = "\n".join([f"• {k}: {v}" for k, v in alert_data["details"].items()])
            slack_message["blocks"].append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Details:*\n{details_text}"
                }
            })
        
        status = failure = None
        try:
            # No redirects, ever: the validated webhook URL is the only
            # permitted destination. A 3xx is a failure, not a forwarding
            # instruction — following it would resend the alert body to an
            # unvalidated target (redirects are how metadata/loopback
            # targets would be reached despite __init__ validation).
            response = requests.post(
                self.slack_webhook_url,
                json=slack_message,
                timeout=5,
                allow_redirects=False,
            )
            status = response.status_code
            if 300 <= status < 400:
                raise RuntimeError("Slack webhook redirect refused")
            response.raise_for_status()
        except Exception as e:
            # Not the text of the error, nor its traceback: requests puts the
            # URL in it, and who has the webhook's URL can post to the channel.
            failure = type(e).__name__
        if failure is not None:
            logger.error("Failed to send Slack alert: %s (status %s)", failure, status)
            return False
        logger.info("Slack alert sent successfully")
        return True
    
    def _send_email(self, alert_data: Dict[str, Any]) -> bool:
        """Send alert via email. Whether the mail server took it."""
        missing = []
        if not self.smtp_user or not self.smtp_password:
            missing.append("SMTP credentials")
        if not self.alert_email_to:
            missing.append("ALERT_EMAIL_TO")
        if missing:
            logger.warning("Email alert not sent, not configured: %s", ", ".join(missing))
            return False
        
        # Create email
        msg = MIMEMultipart('alternative')
        msg['Subject'] = f"[QWED Security] {alert_data['severity']}: {alert_data['title']}"
        msg['From'] = self.smtp_user
        msg['To'] = self.alert_email_to
        
        # HTML body
        html_body = f"""
        <html>
        <body style="font-family: Arial, sans-serif;">
            <h2 style="color: {'#d9534f' if alert_data['severity'] == 'CRITICAL' else '#f0ad4e'};">
                Security Alert: {alert_data['title']}
            </h2>
            <p><strong>Severity:</strong> {alert_data['severity']}</p>
            <p><strong>Organization ID:</strong> {alert_data['organization_id'] or 'N/A'}</p>
            <p><strong>Timestamp:</strong> {alert_data['timestamp']}</p>
            <hr>
            <h3>Message:</h3>
            <p>{alert_data['message']}</p>
        """
        
        if alert_data["details"]:
            html_body += "<h3>Details:</h3><ul>"
            for k, v in alert_data["details"].items():
                html_body += f"<li><strong>{k}:</strong> {v}</li>"
            html_body += "</ul>"
        
        html_body += """
            <hr>
            <p style="color: #666; font-size: 12px;">
                This is an automated security alert from QWED.<br>
                Do not reply to this email.
            </p>
        </body>
        </html>
        """
        
        html_part = MIMEText(html_body, 'html')
        msg.attach(html_part)
        
        # Send email
        accepted = False
        try:
            with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_user, self.smtp_password)
                server.send_message(msg)
                accepted = True
            logger.info(f"Email alert sent to {self.alert_email_to}")
        except Exception as e:
            if accepted:  # Only the goodbye failed: the mail is on its way.
                logger.warning(f"Email alert sent, but the connection did not close cleanly: {e}")
            else:
                logger.error(f"Failed to send email alert: {e}")
        return accepted


# Global alert manager instance
alert_manager = AlertManager()

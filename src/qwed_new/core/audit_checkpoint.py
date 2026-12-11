"""Signed checkpoints of an organisation's audit chain head (#578).

The audit chain detects an edited, reordered or removed entry between the
entries that remain, but not the removal of the newest ones: the shorter
chain still verifies. A checkpoint is the missing piece. It names the
newest chained entry (its id and hash) and how many chained entries the
trail had up to it, signed with the attestation key, and the operator keeps
it outside the database. Later, the trail must still hold that entry,
unchanged, and exactly that many chained entries up to it.

A checkpoint is issued only for a trail that verifies: one with a failed
entry is not endorsed. Entries that predate the chain (no hash) are not
counted and do not stop it.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional

from sqlalchemy import func
from sqlmodel import Session, select

from qwed_new.core import audit_logger as _audit
from qwed_new.core.attestation import get_attestation_service
from qwed_new.core.attestation_formats import CHECKPOINT_TOKEN_TYPE, audience_of_organization
from qwed_new.core.models import VerificationLog

# Why a checkpoint is not issued, or does not hold.
TRAIL_DOES_NOT_VERIFY = "audit_trail_does_not_verify"
NO_CHAINED_ENTRIES = "no_chained_entries"
CHECKPOINT_INVALID = "checkpoint_invalid"
ANOTHER_ORGANISATION = "checkpoint_of_another_organisation"
HEAD_MISSING = "checkpoint_head_missing_or_changed"
ENTRIES_CHANGED = "checkpoint_entries_changed"


class CheckpointRefused(Exception):
    """A checkpoint cannot be issued; ``reason`` says why."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class CheckpointCheck:
    """Whether a checkpoint still holds for the trail, and if not why."""

    holds: bool
    reason: Optional[str] = None
    trail_verifies: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"holds": self.holds, "reason": self.reason, "trail_verifies": self.trail_verifies}


def _chained_entries_verify(organization_id: int) -> tuple[bool, Dict[str, Any]]:
    """Whether every chained entry of the trail verifies now, and the trail's
    tally. Entries that predate the chain are not counted. A row the logger
    cannot read back (SecurityError) is an entry that does not verify."""
    try:
        trail = _audit.get_audit_logger().verify_audit_trail(organization_id)
    except _audit.SecurityError:
        return False, {}
    return not trail["failed_entries"], trail


def issue_checkpoint(organization_id: int) -> Dict[str, Any]:
    """A signed checkpoint of the organisation's trail as it is now.

    The trail is verified first; one with a failed entry, or with no chained
    entry, is refused (CheckpointRefused). The answer carries the token and,
    for reading without decoding it, what it signs.
    """
    verifies, trail = _chained_entries_verify(organization_id)
    if not verifies:
        raise CheckpointRefused(TRAIL_DOES_NOT_VERIFY)
    head_id, head_hash = trail.get("last_entry_id"), trail.get("head_hash")
    entries = trail["verified_entries"]
    if head_id is None or not head_hash or entries < 1:
        raise CheckpointRefused(NO_CHAINED_ENTRIES)
    audience = audience_of_organization(organization_id)
    token, issued_at = get_attestation_service().create_checkpoint_attestation(
        audience=audience, head_id=head_id, head_hash=head_hash, entries=entries,
    )
    return {
        "checkpoint": token,
        "audience": audience,
        "head": {"id": str(head_id), "entry_hash": head_hash},
        "entries": entries,
        "issued_at": issued_at,
    }


def check_checkpoint(organization_id: int, token: Any, at: Optional[float] = None) -> CheckpointCheck:
    """Whether the organisation's trail still holds the checkpoint ``token``.

    The token must verify with this service's key, now or, given ``at``
    (its ``issued_at``, for a kept one), at that time, and name this
    organisation. Then the trail must still hold its head entry, with the
    same hash, and exactly its number of chained entries up to it.
    ``trail_verifies`` says beside it whether every chained entry verifies
    now; entries that predate the chain are not counted.
    """
    if not isinstance(token, str) or not token:
        return CheckpointCheck(False, CHECKPOINT_INVALID)
    is_valid, claims, _error = get_attestation_service().verify_attestation(
        token, token_type=CHECKPOINT_TOKEN_TYPE, at=at,
    )
    signed = claims.get("qwed") if is_valid and isinstance(claims, dict) else None
    head = signed.get("head") if isinstance(signed, dict) else None
    if not isinstance(head, dict):
        return CheckpointCheck(False, CHECKPOINT_INVALID)
    if signed.get("audience") != audience_of_organization(organization_id):
        return CheckpointCheck(False, ANOTHER_ORGANISATION)
    head_id, head_hash, entries = head.get("id"), head.get("entry_hash"), signed.get("entries")
    if type(head_id) is not int or not isinstance(head_hash, str) or type(entries) is not int:
        return CheckpointCheck(False, CHECKPOINT_INVALID)

    with Session(_audit.engine) as session:
        row = session.get(VerificationLog, head_id)
        chained = session.exec(
            select(func.count()).select_from(VerificationLog).where(
                VerificationLog.organization_id == organization_id,
                VerificationLog.id <= head_id,
                # Chained: as audit_logger, a row with no hash is not.
                VerificationLog.entry_hash.is_not(None),
                VerificationLog.entry_hash != "",
            )
        ).one()
    trail_verifies, _trail = _chained_entries_verify(organization_id)
    if row is None or row.organization_id != organization_id or row.entry_hash != head_hash:
        return CheckpointCheck(False, HEAD_MISSING, trail_verifies)
    if chained != entries:
        return CheckpointCheck(False, ENTRIES_CHANGED, trail_verifies)
    return CheckpointCheck(True, None, trail_verifies)

"""
QWED Verified Badge API

Generates SVG badges for verification status, similar to GitHub CI badges.
Can be embedded in READMEs, documentation, and applications.

Endpoints:
    GET /badge/verified?verified=...
    GET /badge/status/{status}
    GET /badge/attestation/{attestation_id}
    GET /badge/custom?label=...&message=...&color=...&logo=...
    GET /badge/engine/{engine}?verified=...

The router is not mounted by the QWED server; an application may mount it
(``create_badge_router``). Every caller-supplied value is checked and
escaped before it enters the SVG, which a browser opening the badge would
otherwise run as a document: text is XML-escaped (quotes too, as it also
fills attributes), a color must be ``#rgb`` or ``#rrggbb``, and text that
XML 1.0 cannot hold (a control character, U+FFFE, U+FFFF, a lone surrogate)
or longer than ``MAX_BADGE_TEXT`` is refused (``BadgeError``). An application
serving a badge itself should send ``SVG_RESPONSE_HEADERS`` with it.
"""

import html
import re
from typing import Optional
from enum import Enum

# The longest label, message, status or engine a caller may give; the limit
# is on the caller's value, before a badge lowercases it or adds a prefix.
MAX_BADGE_TEXT = 100
_HEX_COLOR = re.compile(r"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})")
# C0 controls, DEL and C1 controls, which XML 1.0 forbids (most of them) and
# a badge has no use for; and U+FFFE and U+FFFF, which XML 1.0 forbids too.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\ufffe\uffff]")
# What a browser opening the SVG may load or run: nothing, so a value whose
# escaping were ever missed still could not run script or CSS. The badge needs
# none: its colors and fonts are SVG presentation attributes, which CSP does
# not govern.
SVG_RESPONSE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'",
    "X-Content-Type-Options": "nosniff",
}


class BadgeError(ValueError):
    """A badge value that cannot be put into an SVG safely."""


class BadgeColor(Enum):
    """Badge color presets."""
    SUCCESS = "#4c1"      # Bright green
    VERIFIED = "#00C853"  # QWED green
    FAILED = "#e05d44"    # Red
    WARNING = "#dfb317"   # Yellow
    PENDING = "#9f9f9f"   # Gray
    INFO = "#007ec6"      # Blue
    BLOCKED = "#c62828"   # Dark red


class BadgeStyle(Enum):
    """Badge style options."""
    FLAT = "flat"
    FLAT_SQUARE = "flat-square"
    PLASTIC = "plastic"
    FOR_THE_BADGE = "for-the-badge"


# SVG Templates
FLAT_BADGE_TEMPLATE = '''<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="{width}" height="20" role="img" aria-label="{label}: {message}">
  <title>{label}: {message}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="{width}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="{label_width}" height="20" fill="#555"/>
    <rect x="{label_width}" width="{message_width}" height="20" fill="{color}"/>
    <rect width="{width}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">
    <text aria-hidden="true" x="{label_x}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)">{label}</text>
    <text x="{label_x}" y="140" transform="scale(.1)" fill="#fff">{label}</text>
    <text aria-hidden="true" x="{message_x}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)">{message}</text>
    <text x="{message_x}" y="140" transform="scale(.1)" fill="#fff">{message}</text>
  </g>
  {icon}
</svg>'''

QWED_ICON = '''<g transform="translate({x}, 3) scale(0.7)">
    <path fill="#fff" d="M8 0L0 4v8l8 4 8-4V4L8 0zm0 2l6 3-6 3-6-3 6-3z"/>
  </g>'''

CHECKMARK_ICON = '''<g transform="translate({x}, 4) scale(0.6)">
    <circle cx="7" cy="7" r="7" fill="#fff" fill-opacity="0.3"/>
    <path fill="#fff" d="M6 10l-3-3 1-1 2 2 4-4 1 1z"/>
  </g>'''

X_ICON = '''<g transform="translate({x}, 4) scale(0.6)">
    <circle cx="7" cy="7" r="7" fill="#fff" fill-opacity="0.3"/>
    <path fill="#fff" d="M4 4l6 6M10 4l-6 6" stroke="#fff" stroke-width="1.5"/>
  </g>'''


def _badge_text(value: object, name: str) -> str:
    """``value`` if it is text a badge can show: a string of at most
    MAX_BADGE_TEXT characters with no control character, no U+FFFE or
    U+FFFF, and no lone surrogate: nothing XML 1.0 cannot hold."""
    if not isinstance(value, str):
        raise BadgeError(f"{name} must be text")
    if len(value) > MAX_BADGE_TEXT:
        raise BadgeError(f"{name} is longer than {MAX_BADGE_TEXT} characters")
    if _CONTROL.search(value):
        raise BadgeError(f"{name} contains a control character")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise BadgeError(f"{name} contains a lone surrogate") from None
    return value


def _badge_color(value: object) -> str:
    """``value`` if it is a hex color, ``#rgb`` or ``#rrggbb``."""
    if not isinstance(value, str) or _HEX_COLOR.fullmatch(value) is None:
        raise BadgeError("color must be a hex color: #rgb or #rrggbb")
    return value


def _calculate_text_width(text: str) -> int:
    """Estimate text width in pixels (approximate)."""
    # Average character width of 6.5px for the font
    return int(len(text) * 6.5) + 10


def generate_badge(
    label: str,
    message: str,
    color: str = BadgeColor.SUCCESS.value,
    style: BadgeStyle = BadgeStyle.FLAT,
    include_icon: bool = True,
    icon_type: str = "qwed",  # qwed, checkmark, x
) -> str:
    """
    Generate an SVG badge.
    
    Args:
        label: Left side label (e.g., "QWED")
        message: Right side message (e.g., "verified")
        color: Hex color for message background
        style: Badge style
        include_icon: Whether to include an icon
        icon_type: Type of icon (qwed, checkmark, x)
    
    Returns:
        SVG string

    Raises:
        BadgeError: a label or message that is not short, printable text, or
        a color that is not ``#rgb`` or ``#rrggbb``.
    """
    return _render_badge(
        label=_badge_text(label, "label"),
        message=_badge_text(message, "message"),
        color=_badge_color(color),
        include_icon=include_icon,
        icon_type=icon_type,
    )


def _render_badge(label: str, message: str, color: str, include_icon: bool, icon_type: str) -> str:
    """The SVG for text and a color already checked: the caller's own text by
    ``_badge_text``, which ``status_badge`` and ``attestation_badge`` then
    format (lowercase, ``QWED `` prefix), so the limit applies to what the
    caller gave, not to the formatted text. Text is escaped here, always."""
    # Calculate dimensions
    icon_width = 14 if include_icon else 0
    label_width = _calculate_text_width(label) + icon_width + 6
    message_width = _calculate_text_width(message) + 10
    total_width = label_width + message_width
    
    # Calculate text positions
    label_x = (label_width / 2 + icon_width / 2) * 10  # Scale for transform
    message_x = (label_width + message_width / 2) * 10
    
    # Generate icon
    icon_svg = ""
    if include_icon:
        if icon_type == "checkmark":
            icon_svg = CHECKMARK_ICON.format(x=4)
        elif icon_type == "x":
            icon_svg = X_ICON.format(x=4)
        else:  # qwed
            icon_svg = QWED_ICON.format(x=3)
    
    return FLAT_BADGE_TEMPLATE.format(
        width=total_width,
        label_width=label_width,
        message_width=message_width,
        label=html.escape(label, quote=True),
        message=html.escape(message, quote=True),
        color=color,
        label_x=label_x,
        message_x=message_x,
        icon=icon_svg,
    )


def verified_badge(verified: bool = True) -> str:
    """Generate a QWED verified/failed badge."""
    if verified:
        return generate_badge(
            label="QWED",
            message="verified",
            color=BadgeColor.VERIFIED.value,
            icon_type="checkmark",
        )
    else:
        return generate_badge(
            label="QWED",
            message="failed",
            color=BadgeColor.FAILED.value,
            icon_type="x",
        )


def status_badge(status: str) -> str:
    """Generate a badge for any verification status."""
    status = _badge_text(status, "status")
    status_upper = status.upper()
    
    status_config = {
        "VERIFIED": (BadgeColor.VERIFIED.value, "checkmark"),
        "FAILED": (BadgeColor.FAILED.value, "x"),
        "CORRECTED": (BadgeColor.WARNING.value, "checkmark"),
        "BLOCKED": (BadgeColor.BLOCKED.value, "x"),
        "PENDING": (BadgeColor.PENDING.value, "qwed"),
        "ERROR": (BadgeColor.FAILED.value, "x"),
    }
    
    color, icon = status_config.get(status_upper, (BadgeColor.INFO.value, "qwed"))
    
    # status.lower() can be longer than status (U+0130 lowercases to two
    # characters), so the checked status is rendered without a second limit.
    return _render_badge(
        label="QWED",
        message=status.lower(),
        color=color,
        include_icon=True,
        icon_type=icon,
    )


def attestation_badge(
    attestation_id: Optional[str] = None,
    verified: bool = True,
    engine: Optional[str] = None,
) -> str:
    """Generate a badge for an attestation."""
    if engine is not None:
        engine = _badge_text(engine, "engine")
    if engine:
        label = f"QWED {engine}"
    else:
        label = "QWED"
    
    message = "verified" if verified else "failed"
    color = BadgeColor.VERIFIED.value if verified else BadgeColor.FAILED.value
    icon = "checkmark" if verified else "x"
    
    # The checked engine plus the "QWED " prefix may pass MAX_BADGE_TEXT.
    return _render_badge(
        label=label,
        message=message,
        color=color,
        include_icon=True,
        icon_type=icon,
    )


def custom_badge(
    label: str,
    message: str,
    color: Optional[str] = None,
    logo: bool = True,
) -> str:
    """Generate a custom badge."""
    return generate_badge(
        label=label,
        message=message,
        # The preset only when no color is given: an empty one is refused.
        color=BadgeColor.INFO.value if color is None else color,
        include_icon=logo,
        icon_type="qwed",
    )


# ============================================================================
# FastAPI Router (for integration into main API)
# ============================================================================

def create_badge_router():
    """Create FastAPI router for badge endpoints."""
    try:
        from fastapi import APIRouter, Query, HTTPException
        from fastapi.responses import Response
    except ImportError:
        return None
    
    router = APIRouter(prefix="/badge", tags=["badges"])
    invalid = {400: {"description": "A value the badge cannot show"}}

    def svg_response(make_svg) -> Response:
        try:
            svg = make_svg()
        except BadgeError:
            raise HTTPException(
                status_code=400,
                detail="badge values must be short printable text, and a color #rgb or #rrggbb",
            ) from None
        return Response(content=svg, media_type="image/svg+xml", headers=SVG_RESPONSE_HEADERS)
    
    @router.get("/verified", responses=invalid)
    async def get_verified_badge(verified: bool = True):
        """Get a verified/failed badge."""
        return svg_response(lambda: verified_badge(verified))
    
    @router.get("/status/{status}", responses=invalid)
    async def get_status_badge(status: str):
        """Get a badge for a specific status."""
        return svg_response(lambda: status_badge(status))
    
    @router.get("/attestation/{attestation_id}", responses=invalid)
    async def get_attestation_badge(attestation_id: str):
        """Get a badge for a specific attestation."""
        # In production, look up the attestation
        # For now, return a verified badge
        return svg_response(lambda: attestation_badge(attestation_id=attestation_id, verified=True))
    
    @router.get("/custom", responses=invalid)
    async def get_custom_badge(
        label: str = Query("QWED", max_length=MAX_BADGE_TEXT, description="Left side label"),
        message: str = Query("verified", max_length=MAX_BADGE_TEXT, description="Right side message"),
        color: Optional[str] = Query(None, description="Hex color (e.g., #00C853)"),
        logo: bool = Query(True, description="Include QWED logo"),
    ):
        """Generate a custom badge."""
        return svg_response(lambda: custom_badge(label=label, message=message, color=color, logo=logo))
    
    @router.get("/engine/{engine}", responses=invalid)
    async def get_engine_badge(
        engine: str,
        verified: bool = True,
    ):
        """Get a badge for a specific verification engine."""
        return svg_response(lambda: attestation_badge(verified=verified, engine=engine))
    
    return router


# Pre-generated badge examples (can be served statically)
BADGE_EXAMPLES = {
    "verified": verified_badge(True),
    "failed": verified_badge(False),
    "math_verified": attestation_badge(engine="math", verified=True),
    "logic_verified": attestation_badge(engine="logic", verified=True),
    "code_verified": attestation_badge(engine="code", verified=True),
    "sql_verified": attestation_badge(engine="sql", verified=True),
}


# ============================================================================
# Exports
# ============================================================================

__all__ = [
    "BadgeError",
    "MAX_BADGE_TEXT",
    "SVG_RESPONSE_HEADERS",
    "generate_badge",
    "verified_badge",
    "status_badge",
    "attestation_badge",
    "custom_badge",
    "create_badge_router",
    "BadgeColor",
    "BadgeStyle",
    "BADGE_EXAMPLES",
]

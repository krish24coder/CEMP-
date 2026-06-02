"""
app/utils/qr_generator.py
──────────────────────────
QR code generation with HMAC-based payload signing.

Security model
──────────────
The QR payload is:   <ticket_id>:<hmac_sha256_hex>

HMAC is computed with:
    key  = settings.secret_key  (server secret, never in the QR)
    msg  = ticket_id

This lets any scanner verify authenticity without hitting the DB first
(offline mode). The final DB check then confirms status (active/used/expired).

The image is returned as a base64-encoded PNG so mobile clients can render
it directly via  <img src="data:image/png;base64,<qr_image_b64>"> —
no static file hosting required.
"""

import base64
import hashlib
import hmac
import io
import logging
from typing import Tuple

import qrcode
from qrcode.image.styledpil import StyledPilImage
from qrcode.image.styles.moduledrawers.pil import RoundedModuleDrawer
from qrcode.image.styles.colormasks import SolidFillColorMask
from PIL import Image, ImageDraw, ImageFont

from app.core.config import settings

logger = logging.getLogger(__name__)

# ── HMAC helpers ─────────────────────────────────────────────────────────────

def _sign_ticket_id(ticket_id: str) -> str:
    """Return hex HMAC-SHA256 of ticket_id using the app secret key."""
    return hmac.new(
        key=settings.secret_key.encode(),
        msg=ticket_id.encode(),
        digestmod=hashlib.sha256,
    ).hexdigest()


def build_qr_payload(ticket_id: str) -> str:
    """
    Build the string that gets encoded into the QR image.
    Format:  TKT-XXXXXXXX:hmac_hex
    """
    sig = _sign_ticket_id(ticket_id)
    return f"{ticket_id}:{sig}"


def verify_qr_payload(qr_data: str) -> Tuple[bool, str]:
    """
    Parse and cryptographically verify the QR payload.
    Returns (is_valid, ticket_id).
    Always use constant-time comparison to prevent timing attacks.
    """
    try:
        parts = qr_data.strip().split(":")
        if len(parts) != 2:
            return False, ""
        ticket_id, provided_sig = parts[0], parts[1]
        expected_sig = _sign_ticket_id(ticket_id)
        is_valid = hmac.compare_digest(expected_sig, provided_sig)
        return is_valid, ticket_id if is_valid else ""
    except Exception as exc:
        logger.warning("QR payload verification failed: %s", exc)
        return False, ""


# ── Image generation ──────────────────────────────────────────────────────────

_TICKET_TYPE_COLORS = {
    "vip":      ((79, 70, 229),  (255, 255, 255)),  # indigo on white
    "premium":  ((15, 14, 26),   (255, 255, 255)),  # dark on white
    "standard": ((31, 41, 55),   (255, 255, 255)),  # gray-dark on white
}


def generate_qr_image_b64(qr_payload: str, ticket_type: str = "standard") -> str:
    """
    Generate a styled QR code PNG and return it as a base64 string.
    The returned value is ALREADY prefixed with 'data:image/png;base64,'
    so it can be used directly as an <img> src attribute.
    """
    front_color, back_color = _TICKET_TYPE_COLORS.get(
        ticket_type, _TICKET_TYPE_COLORS["standard"]
    )

    qr = qrcode.QRCode(
        version=None,           # auto-size
        error_correction=qrcode.constants.ERROR_CORRECT_H,  # highest — survives logos
        box_size=10,
        border=4,
    )
    qr.add_data(qr_payload)
    qr.make(fit=True)

    img: Image.Image = qr.make_image(
        image_factory=StyledPilImage,
        module_drawer=RoundedModuleDrawer(),
        color_mask=SolidFillColorMask(
            front_color=front_color,
            back_color=back_color,
        ),
    )

    # Upscale for retina displays
    size = 400
    img = img.resize((size, size), Image.LANCZOS)

    buffer = io.BytesIO()
    img.save(buffer, format="PNG", optimize=True)
    b64 = base64.b64encode(buffer.getvalue()).decode()
    return f"data:image/png;base64,{b64}"


def extract_b64_bytes(data_uri: str) -> bytes:
    """Strip the data-URI prefix and return raw bytes (for saving to disk)."""
    _, b64 = data_uri.split(",", 1)
    return base64.b64decode(b64)
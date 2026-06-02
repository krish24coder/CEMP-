"""
app/services/ticket_service.py
───────────────────────────────
All ticket business logic lives here:
  - create ticket + QR
  - fetch tickets (list / single)
  - verify QR and mark used
  - cancel ticket

Design choices
──────────────
* QR payload is signed with HMAC so scanners can detect forgeries before
  a DB round-trip.
* Ticket status transitions are: active → used | expired | cancelled.
* is_expired() checks are done at query time so the status field in the DB
  stays authoritative; the response is the source of truth for mobile.
"""

import logging
from datetime import timezone
from typing import Any, Optional

from bson import ObjectId

from app.core.exceptions import (
    BadRequestError,
    ForbiddenError,
    NotFoundError,
    TicketAlreadyUsedError,
    TicketExpiredError,
)
from app.db.mongodb import get_db
from app.models.ticket import TicketStatus
from app.schemas.ticket import (
    CreateTicketRequest,
    MobileTicketResponse,
    TicketListResponse,
    TicketResponse,
    VerificationResponse,
    QRCodeInfo,
)
from app.utils.helpers import (
    doc_to_str_id,
    generate_ticket_id,
    is_expired,
    paginate,
    ticket_badge_color,
    to_iso,
    utc_now,
)
from app.utils.qr_generator import (
    build_qr_payload,
    generate_qr_image_b64,
    verify_qr_payload,
)

logger = logging.getLogger(__name__)


# ── Create ────────────────────────────────────────────────────────────────────

async def create_ticket(user_id: str, data: CreateTicketRequest) -> TicketResponse:
    """
    1. Generate unique ticket_id
    2. Build HMAC-signed QR payload
    3. Render QR PNG as base64
    4. Persist to MongoDB
    5. Return full TicketResponse
    """
    db = get_db()
    now = utc_now()

    # Retry loop handles (extremely unlikely) ticket_id collisions
    for _ in range(5):
        ticket_id = generate_ticket_id()
        if not await db.tickets.find_one({"ticket_id": ticket_id}):
            break
    else:
        raise BadRequestError("Could not generate a unique ticket ID. Try again.")

    qr_payload = build_qr_payload(ticket_id)
    qr_image_b64 = generate_qr_image_b64(qr_payload, data.ticket_type)

    doc: dict[str, Any] = {
        "ticket_id": ticket_id,
        "user_id": user_id,
        "event_id": data.event_id,
        "event_name": data.event_name,
        "event_description": data.event_description,
        "event_date": data.event_date,
        "event_venue": data.event_venue,
        "seat_info": data.seat_info,
        "ticket_type": data.ticket_type,
        "qr_data": qr_payload,
        "qr_image_b64": qr_image_b64,
        "status": TicketStatus.ACTIVE,
        "scanned_at": None,
        "scanned_by": None,
        "price": data.price,
        "currency": data.currency,
        "metadata": data.metadata,
        "expires_at": data.expires_at,
        "created_at": now,
        "updated_at": now,
    }

    result = await db.tickets.insert_one(doc)
    doc["_id"] = result.inserted_id
    logger.info("Ticket created: %s for user %s", ticket_id, user_id)
    return _to_ticket_response(doc)


# ── Read ─────────────────────────────────────────────────────────────────────

async def get_ticket_by_id(ticket_id: str, requesting_user: dict) -> TicketResponse:
    db = get_db()
    doc = await db.tickets.find_one({"ticket_id": ticket_id})
    if not doc:
        raise NotFoundError("Ticket")

    # Non-admins can only see their own tickets
    if requesting_user["role"] not in ("admin", "scanner"):
        if doc["user_id"] != requesting_user["id"]:
            raise ForbiddenError("You don't have access to this ticket.")

    return _to_ticket_response(doc)


async def list_user_tickets(
    user_id: str,
    page: int = 1,
    page_size: int = 20,
    status_filter: Optional[str] = None,
) -> TicketListResponse:
    db = get_db()
    query: dict[str, Any] = {"user_id": user_id}
    if status_filter:
        query["status"] = status_filter

    skip, limit = paginate(page, page_size)
    total = await db.tickets.count_documents(query)
    cursor = db.tickets.find(query).sort("created_at", -1).skip(skip).limit(limit)
    docs = await cursor.to_list(length=limit)

    return TicketListResponse(
        tickets=[_to_mobile_response(d) for d in docs],
        total=total,
        page=page,
        page_size=page_size,
    )


async def list_all_tickets(
    page: int = 1,
    page_size: int = 50,
    status_filter: Optional[str] = None,
    event_id: Optional[str] = None,
) -> TicketListResponse:
    """Admin-only: list all tickets with optional filters."""
    db = get_db()
    query: dict[str, Any] = {}
    if status_filter:
        query["status"] = status_filter
    if event_id:
        query["event_id"] = event_id

    skip, limit = paginate(page, page_size)
    total = await db.tickets.count_documents(query)
    cursor = db.tickets.find(query).sort("created_at", -1).skip(skip).limit(limit)
    docs = await cursor.to_list(length=limit)

    return TicketListResponse(
        tickets=[_to_mobile_response(d) for d in docs],
        total=total,
        page=page,
        page_size=page_size,
    )


# ── QR Verification ───────────────────────────────────────────────────────────

async def verify_ticket(qr_data: str, scanner_user_id: str) -> VerificationResponse:
    """
    Full verification flow:
      1. Cryptographically verify HMAC signature in QR data.
      2. Fetch ticket from DB.
      3. Check status and expiry.
      4. Mark as USED atomically.
    """
    # Step 1: signature check
    sig_valid, ticket_id = verify_qr_payload(qr_data)
    if not sig_valid:
        logger.warning("Invalid QR payload received: %s", qr_data[:40])
        return VerificationResponse(valid=False, message="QR code is invalid or has been tampered with.")

    # Step 2: DB lookup
    db = get_db()
    doc = await db.tickets.find_one({"ticket_id": ticket_id})
    if not doc:
        return VerificationResponse(valid=False, message="Ticket not found in database.", ticket_id=ticket_id)

    previous_status = doc["status"]

    # Step 3: expiry check
    if is_expired(doc.get("expires_at")):
        # Lazily update status to expired
        await db.tickets.update_one(
            {"ticket_id": ticket_id},
            {"$set": {"status": TicketStatus.EXPIRED, "updated_at": utc_now()}},
        )
        return VerificationResponse(
            valid=False,
            message="Ticket has expired.",
            ticket_id=ticket_id,
            previous_status=previous_status,
        )

    # Step 4: status check
    if previous_status == TicketStatus.USED:
        raise TicketAlreadyUsedError()

    if previous_status in (TicketStatus.EXPIRED, TicketStatus.CANCELLED):
        return VerificationResponse(
            valid=False,
            message=f"Ticket is {previous_status}.",
            ticket_id=ticket_id,
            previous_status=previous_status,
        )

    # Step 5: atomic mark as USED
    now = utc_now()
    update_result = await db.tickets.find_one_and_update(
        {"ticket_id": ticket_id, "status": TicketStatus.ACTIVE},
        {
            "$set": {
                "status": TicketStatus.USED,
                "scanned_at": now,
                "scanned_by": scanner_user_id,
                "updated_at": now,
            }
        },
        return_document=True,
    )

    if not update_result:
        # Race condition: another scanner got there first
        raise TicketAlreadyUsedError()

    # Fetch holder name for response
    holder_name = await _get_holder_name(doc["user_id"])

    logger.info("Ticket VERIFIED & marked used: %s by scanner %s", ticket_id, scanner_user_id)

    return VerificationResponse(
        valid=True,
        message="✅ Ticket verified successfully. Entry granted.",
        ticket_id=ticket_id,
        event_name=doc["event_name"],
        event_date=to_iso(doc.get("event_date")),
        event_venue=doc["event_venue"],
        seat_info=doc.get("seat_info"),
        ticket_type=doc["ticket_type"],
        holder_name=holder_name,
        scanned_at=to_iso(now),
        previous_status=previous_status,
    )


# ── Update / Cancel ───────────────────────────────────────────────────────────

async def cancel_ticket(ticket_id: str, requesting_user: dict) -> dict:
    db = get_db()
    doc = await db.tickets.find_one({"ticket_id": ticket_id})
    if not doc:
        raise NotFoundError("Ticket")

    # Only owner or admin can cancel
    if requesting_user["role"] != "admin" and doc["user_id"] != requesting_user["id"]:
        raise ForbiddenError()

    if doc["status"] != TicketStatus.ACTIVE:
        raise BadRequestError(f"Cannot cancel a ticket with status '{doc['status']}'.")

    await db.tickets.update_one(
        {"ticket_id": ticket_id},
        {"$set": {"status": TicketStatus.CANCELLED, "updated_at": utc_now()}},
    )
    return {"message": f"Ticket {ticket_id} cancelled successfully."}


# ── Private helpers ───────────────────────────────────────────────────────────

def _to_ticket_response(doc: dict) -> TicketResponse:
    doc = doc_to_str_id(doc)
    return TicketResponse(
        ticket_id=doc["ticket_id"],
        user_id=doc["user_id"],
        event_name=doc["event_name"],
        event_description=doc.get("event_description"),
        event_date=to_iso(doc.get("event_date")),
        event_venue=doc["event_venue"],
        seat_info=doc.get("seat_info"),
        ticket_type=doc["ticket_type"],
        status=doc["status"],
        price=doc.get("price", 0.0),
        currency=doc.get("currency", "USD"),
        qr=QRCodeInfo(
            qr_data=doc["qr_data"],
            qr_image_b64=doc["qr_image_b64"],
        ),
        scanned_at=to_iso(doc.get("scanned_at")),
        scanned_by=doc.get("scanned_by"),
        created_at=to_iso(doc.get("created_at")),
        expires_at=to_iso(doc.get("expires_at")),
        metadata=doc.get("metadata", {}),
    )


def _to_mobile_response(doc: dict) -> MobileTicketResponse:
    doc = doc_to_str_id(doc)
    expired = is_expired(doc.get("expires_at"))
    return MobileTicketResponse(
        ticket_id=doc["ticket_id"],
        event_name=doc["event_name"],
        event_description=doc.get("event_description"),
        event_date=to_iso(doc.get("event_date")),
        event_venue=doc["event_venue"],
        seat_info=doc.get("seat_info"),
        ticket_type=doc["ticket_type"],
        status=doc["status"],
        price=doc.get("price", 0.0),
        currency=doc.get("currency", "USD"),
        qr_image_b64=doc["qr_image_b64"],
        expires_at=to_iso(doc.get("expires_at")),
        is_expired=expired,
        badge_color=ticket_badge_color(doc["ticket_type"]),
    )


async def _get_holder_name(user_id: str) -> Optional[str]:
    try:
        db = get_db()
        user = await db.users.find_one({"_id": ObjectId(user_id)}, {"full_name": 1})
        return user["full_name"] if user else None
    except Exception:
        return None
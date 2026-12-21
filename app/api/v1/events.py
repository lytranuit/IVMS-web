import hmac
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.deps import require_role
from app.core.security import verify_webhook_signature
from app.models.device import Device
from app.models.user import User
from app.services import alert_stream, audit_service, event_service, person_service

router = APIRouter(prefix="/api/v1/events", tags=["Access Events"])

ANY_ROLE = ("ADMIN", "HR", "VIEWER")


class EventSyncIn(BaseModel):
    hours: float = 24
    device_id: int | None = None
    device_ids: list[int] | None = None


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


async def _verify_webhook_source(request: Request, db: AsyncSession) -> str | None:
    """Authorize device webhook calls by X-Webhook-Token or active Device.host IP allowlist."""
    peer_ip = (_ip(request) or "").strip()
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    is_loopback_peer = peer_ip in ("127.0.0.1", "::1", "testclient")
    effective_ip = forwarded if (is_loopback_peer and forwarded) else peer_ip

    configured_secret = (settings.webhook_secret or "").strip()
    provided_token = (
        request.headers.get("X-Webhook-Token")
        or request.headers.get("x-webhook-token")
        or ""
    ).strip()
    if configured_secret and provided_token and hmac.compare_digest(configured_secret, provided_token):
        return effective_ip or None

    if not settings.webhook_allowed_device_ips_only:
        if configured_secret and not provided_token:
            raise HTTPException(status_code=403, detail="Missing or invalid X-Webhook-Token")
        return effective_ip or None

    # Allow only active registered Device.host IPs (or non-proxied loopback in non-production tests)
    active_hosts = set(
        (await db.execute(select(Device.host).where(Device.is_active.is_(True)))).scalars().all()
    )
    if effective_ip and effective_ip in active_hosts:
        return effective_ip
    if is_loopback_peer and not forwarded and (settings.app_env or "").lower() != "production":
        return effective_ip or None

    raise HTTPException(
        status_code=403,
        detail="Unauthorized webhook source IP (not a registered active device and missing valid X-Webhook-Token)",
    )


@router.get("")
async def list_events(
    device_id: int | None = None,
    employee_no: str | None = None,
    q: str | None = None,
    start: str | None = None,
    end: str | None = None,
    result: Literal["granted", "denied", "other"] | None = None,
    page: int = 1,
    per_page: int = 50,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    start_dt = person_service.parse_datetime_input(start) if start else None
    end_dt = person_service.parse_datetime_input(end) if end else None
    data = await event_service.list_events(
        db, device_id=device_id, employee_no=employee_no, q=q,
        start=start_dt, end=end_dt, result=result, page=page, per_page=per_page,
    )
    from app.services.factory_catalog import format_door_label, parse_door_labels

    dev_ids = sorted({int(e.device_id) for e in data["items"] if e.device_id is not None})
    labels_by_dev: dict[int, dict] = {}
    if dev_ids:
        rows = (await db.execute(select(Device.id, Device.door_labels).where(Device.id.in_(dev_ids)))).all()
        for did, raw_lbls in rows:
            labels_by_dev[int(did)] = parse_door_labels(raw_lbls)

    enriched_persons = await event_service.enrich_events_with_persons(db, data["items"])
    items_out = []
    for e in data["items"]:
        dlbl = None
        if e.device_id is not None and e.door_no is not None:
            entry = (labels_by_dev.get(int(e.device_id)) or {}).get(str(e.door_no))
            if entry:
                dlbl = format_door_label(entry, int(e.door_no))
        emp_override, name_override = enriched_persons.get(e.id, (None, None))
        items_out.append(
            event_service.event_to_dict(
                e,
                door_label=dlbl,
                employee_no=emp_override,
                person_name=name_override,
            )
        )

    return {
        "items": items_out,
        "total": data["total"], "page": data["page"], "per_page": data["per_page"],
        "pages": data["pages"],
    }


@router.post("/sync", dependencies=[Depends(require_csrf)])
async def sync_events(
    body: EventSyncIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    hours = max(0.1, min(float(body.hours or 24), 168.0))
    device_ids = list(body.device_ids or [])
    if body.device_id:
        device_ids = [body.device_id]
    results = await event_service.sync_all_events(db, hours=hours, device_ids=device_ids or None)
    totals = {
        "fetched": sum(int(r.get("fetched") or 0) for r in results),
        "synced": sum(int(r.get("synced") or 0) for r in results),
        "skipped": sum(int(r.get("skipped") or 0) for r in results),
        "failed_devices": sum(1 for r in results if r.get("error")),
    }
    await audit_service.log(
        db, current_user.username, "EVENTS_SYNC", "event", None,
        f"devices={len(results)} synced={totals['synced']} skipped={totals['skipped']}",
        _ip(request),
    )
    await db.commit()
    if totals["synced"] > 0:
        from app.services import sql_server_service
        sql_server_service.notify_new_events()
    return {"status": "ok", "devices": results, "totals": totals}


@router.post("/hikvision-push")
async def hikvision_push_webhook(
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Device HTTP Listening / Alarm Host webhook (authorized via active Device IP or X-Webhook-Token)."""
    client_ip = await _verify_webhook_source(request, db)

    raw_body = await request.body()
    sig = request.headers.get("X-Event-Signature")
    if not verify_webhook_signature(raw_body, sig):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")

    if not raw_body or not raw_body.strip():
        return {"status": "heartbeat", "accepted": 0, "skipped": 0}

    ct = request.headers.get("content-type", "")
    parsed_events = alert_stream.parse_hikvision_alert_payload(raw_body, ct)
    if not parsed_events:
        return {"status": "heartbeat", "accepted": 0, "skipped": 0}

    accepted = 0
    skipped = 0
    matched_device_name = None

    for item in parsed_events:
        device = await alert_stream.resolve_device_for_push(db, item, client_ip=client_ip)
        if device is not None:
            matched_device_name = device.name
        ev = await event_service.ingest_raw_event_record(
            db, device, item, source_ip=client_ip,
        )
        if ev is not None:
            accepted += 1
        else:
            skipped += 1

    await db.commit()
    if accepted > 0:
        from app.services import sql_server_service
        sql_server_service.notify_new_events()

    return {
        "status": "ok",
        "accepted": accepted,
        "skipped": skipped,
        "device": matched_device_name,
    }


@router.get("/stream-status")
async def get_stream_status(
    request: Request,
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    base = str(request.base_url).rstrip("/")
    status_data = alert_stream.alert_stream_manager.get_status()
    status_data["webhook_url"] = f"{base}/api/v1/events/hikvision-push"
    return status_data


@router.get("/export.csv")
async def export_events_csv(
    device_id: int | None = None,
    employee_no: str | None = None,
    q: str | None = None,
    start: str | None = None,
    end: str | None = None,
    result: Literal["granted", "denied", "other"] | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    csv_text = await event_service.export_events_csv(
        db, device_id=device_id, employee_no=employee_no, q=q,
        start=person_service.parse_datetime_input(start) if start else None,
        end=person_service.parse_datetime_input(end) if end else None,
        result=result,
    )
    return Response(
        content="\ufeff" + csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="access_events.csv"'},
    )

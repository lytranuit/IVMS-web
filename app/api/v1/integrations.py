import socket
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.deps import require_role
from app.models.access_group import AccessGroup, AccessGroupDoor
from app.models.device import Device
from app.models.person import PersonCard
from app.models.person_folder import PersonFolder
from app.models.user import User
from app.services import (
    access_group_service,
    api_key_service,
    audit_service,
    folder_service,
    person_service,
)

router = APIRouter(prefix="/api/v1/integrations", tags=["Integrations & API Keys"])

WRITE_ROLES = ("ADMIN", "HR")


class ApiKeyCreateIn(BaseModel):
    name: str
    role: str = "ADMIN"


class ProvisionPersonIn(BaseModel):
    employee_no: str
    full_name: str
    folder_id: int | None = None
    folder_name: str | None = None
    gender: str | None = None
    phone: str | None = None
    email: str | None = None
    status: str | None = "active"
    pin: str | None = None
    note: str | None = None
    cards: list[str | dict[str, Any]] | None = None
    fingerprints: list[dict[str, Any]] | None = None
    face_base64: str | None = None
    validity_start: str | None = None
    validity_end: str | None = None
    access_group_ids: list[int] | None = None
    access_group_names: list[str] | None = None
    door_codes: list[str] | None = None
    replace_existing_groups: bool = False
    sync_to_devices: bool = True


class RevokePersonIn(BaseModel):
    employee_no: str | None = None
    person_id: int | None = None
    deactivate_person: bool = True
    remove_from_groups: bool = True
    delete_on_devices: bool = True
    device_ids: list[int] | None = None


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def detect_lan_ips() -> list[str]:
    ips: list[str] = []
    probe_targets = []
    if settings.sql_server_default_host and not settings.sql_server_default_host.startswith("127."):
        probe_targets.append((settings.sql_server_default_host, settings.sql_server_default_port or 80))
    probe_targets.extend([("8.8.8.8", 80), ("10.255.255.255", 1)])
    for target_host, target_port in probe_targets:
        try:
            # Outbound UDP trick returns primary LAN interface IP without sending packets
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect((target_host, int(target_port)))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127.") and not ip.startswith("169.254.") and ip not in ips:
                    ips.append(ip)
                    break
            finally:
                s.close()
        except Exception:
            continue
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


@router.get("/network-info")
async def get_network_info(
    request: Request,
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    lan_ips = detect_lan_ips()
    primary_ip = lan_ips[0] if lan_ips else "127.0.0.1"
    port = request.url.port or settings.port or 8000
    base_url = f"http://{primary_ip}:{port}"
    return {
        "primary_lan_ip": primary_ip,
        "lan_ips": lan_ips,
        "port": port,
        "bind_host": settings.host or "0.0.0.0",
        "lan_url": base_url,
        "swagger_url": f"{base_url}/docs",
        "provision_url": f"{base_url}/api/v1/integrations/provision-person",
        "revoke_url": f"{base_url}/api/v1/integrations/revoke-person",
    }


@router.get("/api-keys")
async def list_api_keys(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    keys = await api_key_service.list_api_keys(db)
    return {"items": [api_key_service.serialize_api_key(k) for k in keys]}


@router.post("/api-keys", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
async def create_api_key(
    body: ApiKeyCreateIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        key_obj, raw_key = await api_key_service.create_api_key(db, body.name, body.role)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db, current_user.username, "API_KEY_CREATE", "api_key", str(key_obj.id),
        f"{key_obj.name} (role={key_obj.role}, prefix={key_obj.key_prefix})",
        _ip(request),
    )
    await db.commit()
    payload = api_key_service.serialize_api_key(key_obj)
    payload["api_key"] = raw_key
    return payload


@router.post("/api-keys/{key_id}/toggle", dependencies=[Depends(require_csrf)])
async def toggle_api_key(
    key_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    key_obj = await api_key_service.toggle_api_key(db, key_id)
    if key_obj is None:
        raise HTTPException(status_code=404, detail="API Key không tồn tại")
    await audit_service.log(
        db, current_user.username, "API_KEY_TOGGLE", "api_key", str(key_obj.id),
        f"{key_obj.name} active={key_obj.is_active}",
        _ip(request),
    )
    await db.commit()
    return api_key_service.serialize_api_key(key_obj)


@router.delete("/api-keys/{key_id}", dependencies=[Depends(require_csrf)])
async def delete_api_key(
    key_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    ok = await api_key_service.delete_api_key(db, key_id)
    if not ok:
        raise HTTPException(status_code=404, detail="API Key không tồn tại")
    await audit_service.log(
        db, current_user.username, "API_KEY_DELETE", "api_key", str(key_id),
        "deleted", _ip(request),
    )
    await db.commit()
    return {"status": "ok"}


@router.post("/provision-person", dependencies=[Depends(require_csrf)])
async def provision_person(
    body: ProvisionPersonIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    """All-in-one external integration endpoint:
    Upsert Person (+ Folder + Cards + Fingerprints + Face) -> Assign Access Groups -> Sync to AC devices.
    """
    emp_no = (body.employee_no or "").strip()[:32]
    full_name = (body.full_name or "").strip()
    if not emp_no:
        raise HTTPException(status_code=400, detail="employee_no là bắt buộc")
    if not full_name:
        raise HTTPException(status_code=400, detail="full_name là bắt buộc")

    # 1. Resolve or auto-create folder
    resolved_folder_id: int | None = None
    resolved_folder_name: str | None = None
    if body.folder_id is not None:
        f_obj = await folder_service.get_folder(db, int(body.folder_id))
        if f_obj is None:
            raise HTTPException(status_code=400, detail=f"folder_id={body.folder_id} không tồn tại")
        resolved_folder_id = f_obj.id
        resolved_folder_name = f_obj.name
    elif body.folder_name and body.folder_name.strip():
        fname = body.folder_name.strip()
        all_folders = list((await db.execute(select(PersonFolder))).scalars().all())
        matched_f = next((f for f in all_folders if f.name.strip().lower() == fname.lower()), None)
        if matched_f is None:
            matched_f = await folder_service.create_folder(db, fname)
        resolved_folder_id = matched_f.id
        resolved_folder_name = matched_f.name

    # 2. Upsert Person
    v_start = person_service.parse_datetime_input(body.validity_start)
    v_end = person_service.parse_datetime_input(body.validity_end)
    existing = await person_service.get_by_employee_no(db, emp_no)
    created = existing is None

    if existing is None:
        create_data = {
            "employee_no": emp_no,
            "full_name": full_name,
            "gender": body.gender,
            "folder_id": resolved_folder_id,
            "phone": body.phone,
            "email": body.email,
            "status": body.status or "active",
            "validity_start": v_start,
            "validity_end": v_end,
            "pin": body.pin,
            "note": body.note,
        }
        try:
            person = await person_service.create_person(db, create_data)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    else:
        upd_data: dict[str, Any] = {"full_name": full_name}
        if body.gender is not None:
            upd_data["gender"] = body.gender
        if resolved_folder_id is not None:
            upd_data["folder_id"] = resolved_folder_id
        if body.phone is not None:
            upd_data["phone"] = body.phone
        if body.email is not None:
            upd_data["email"] = body.email
        if body.status is not None:
            upd_data["status"] = body.status
        if body.validity_start is not None:
            upd_data["validity_start"] = v_start
        if body.validity_end is not None:
            upd_data["validity_end"] = v_end
        if body.pin is not None:
            upd_data["pin"] = body.pin
        if body.note is not None:
            upd_data["note"] = body.note
        try:
            person = await person_service.update_person(db, existing.id, upd_data)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    # 3. Upsert Cards
    cards_added: list[str] = []
    if body.cards is not None:
        for item in body.cards:
            if isinstance(item, dict):
                cno = str(item.get("card_no") or "").strip()[:32]
                ctype = str(item.get("card_type") or "normalCard").strip() or "normalCard"
                cnote = item.get("note")
            else:
                cno = str(item or "").strip()[:32]
                ctype = "normalCard"
                cnote = None
            if not cno:
                continue
            existing_card = (await db.execute(
                select(PersonCard).where(PersonCard.card_no == cno)
            )).scalar_one_or_none()
            if existing_card is None:
                db.add(PersonCard(person_id=person.id, card_no=cno, card_type=ctype, note=cnote))
                await db.flush()
                cards_added.append(cno)
            elif existing_card.person_id != person.id:
                raise HTTPException(status_code=400, detail=f"Thẻ {cno} đã được gán cho nhân sự khác")

    # 4. Upsert Fingerprints (if provided)
    fp_added = 0
    if body.fingerprints:
        for fp_item in body.fingerprints:
            try:
                await person_service.add_fingerprint(db, person.id, fp_item)
                fp_added += 1
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))

    # 5. Face Base64 (if provided)
    if body.face_base64:
        try:
            await person_service.save_face_base64(db, person, body.face_base64)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    await db.refresh(person, ["cards", "fingerprints"])

    # 6. Resolve Access Groups by ID, Name, and Door Codes
    matched_group_ids: set[int] = set()
    unmatched_group_names: list[str] = []
    unmatched_door_codes: list[str] = []

    all_groups = list((await db.execute(select(AccessGroup))).scalars().all())
    group_by_id = {g.id: g for g in all_groups}
    group_by_lower = {g.name.strip().lower(): g for g in all_groups}

    for gid in body.access_group_ids or []:
        if int(gid) in group_by_id:
            matched_group_ids.add(int(gid))
        else:
            raise HTTPException(status_code=400, detail=f"access_group_id={gid} không tồn tại")

    for gname in body.access_group_names or []:
        clean_gn = str(gname or "").strip()
        if not clean_gn:
            continue
        g_obj = group_by_lower.get(clean_gn.lower())
        if g_obj is not None:
            matched_group_ids.add(g_obj.id)
        else:
            unmatched_group_names.append(clean_gn)

    if body.door_codes:
        devices = list((await db.execute(select(Device).where(Device.is_active.is_(True)))).scalars().all())
        refs = [{"code": str(c).strip(), "room_no": ""} for c in body.door_codes if str(c).strip()]
        resolved_pairs, unmapped = access_group_service.resolve_door_refs_for_devices(devices, refs)
        unmatched_door_codes = [u["code"] for u in unmapped if u.get("code")]
        if resolved_pairs:
            pair_set = set(resolved_pairs)
            door_rows = list((await db.execute(select(AccessGroupDoor))).scalars().all())
            for dr in door_rows:
                if (dr.device_id, dr.door_no) in pair_set:
                    matched_group_ids.add(dr.access_group_id)

    has_group_spec = any([
        body.access_group_ids is not None,
        body.access_group_names is not None,
        body.door_codes is not None,
    ])
    group_result = {"added": 0, "removed": 0, "group_ids": []}
    if has_group_spec or body.replace_existing_groups:
        group_result = await person_service.set_person_groups(
            db, person.id, sorted(matched_group_ids), replace=body.replace_existing_groups,
        )

    # 7. Sync to target AC devices if requested
    sync_result = None
    if body.sync_to_devices:
        sync_result = await person_service.sync_person_to_devices(
            db, person.id, action="integration_provision",
        )

    folder_map = {f.id: f.name for f in (await db.execute(select(PersonFolder))).scalars().all()}
    group_map = await person_service.get_person_group_map(db, [person.id])

    await audit_service.log(
        db,
        current_user.username,
        "INTEGRATION_PROVISION_PERSON",
        "person",
        str(person.id),
        (
            f"{person.employee_no} ({'created' if created else 'updated'}) "
            f"cards+={len(cards_added)} groups={len(group_map.get(person.id, []))} "
            f"sync={body.sync_to_devices}"
        ),
        _ip(request),
    )
    await db.commit()

    return {
        "ok": True if sync_result is None else bool(sync_result.get("ok")),
        "created": created,
        "person": person_service.person_to_dict(person, folder_map.get(person.folder_id), group_map.get(person.id, [])),
        "folder": {"id": resolved_folder_id, "name": resolved_folder_name} if resolved_folder_id else None,
        "cards_added": cards_added,
        "fingerprints_added": fp_added,
        "assigned_groups": [{"id": g.id, "name": g.name} for g in group_map.get(person.id, [])],
        "groups_delta": group_result,
        "unmatched_group_names": unmatched_group_names,
        "unmatched_door_codes": unmatched_door_codes,
        "sync": sync_result,
    }


@router.post("/revoke-person", dependencies=[Depends(require_csrf)])
async def revoke_person(
    body: RevokePersonIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    """Quickly revoke a person's access on offboarding: remove from Access Groups + revoke on AC devices."""
    person = None
    if body.person_id is not None:
        person = await person_service.get_person(db, int(body.person_id))
    elif body.employee_no and body.employee_no.strip():
        person = await person_service.get_by_employee_no(db, body.employee_no.strip())
    else:
        raise HTTPException(status_code=400, detail="Cần truyền employee_no hoặc person_id")

    if person is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy nhân sự")

    res = await person_service.revoke_person_access(
        db,
        person,
        device_ids=body.device_ids,
        deactivate_person=body.deactivate_person,
        remove_from_groups=body.remove_from_groups,
        delete_on_devices=body.delete_on_devices,
    )
    await audit_service.log(
        db,
        current_user.username,
        "INTEGRATION_REVOKE_PERSON",
        "person",
        str(person.id),
        f"{person.employee_no}: {res.get('message', '')}",
        _ip(request),
    )
    await db.commit()
    return res

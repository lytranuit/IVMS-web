import asyncio
import re
import socket
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.deps import require_role
from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.device import Device
from app.models.person import Person, PersonCard
from app.models.person_folder import PersonFolder
from app.models.person_sync_log import PersonSyncLog
from app.models.user import User
from app.services import (
    access_group_service,
    api_key_service,
    audit_service,
    device_service,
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


class AccessChangeItemIn(BaseModel):
    employee_no: str
    full_name: str | None = None
    stt: int | None = None
    access_group_id: int | None = None
    access_group_name: str | None = None
    grant: bool = True


class ApplyAccessChangesIn(BaseModel):
    request_ref: str | None = None
    sync_to_devices: bool = True
    auto_create_person: bool = True
    changes: list[AccessChangeItemIn]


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
        "apply_access_changes_url": f"{base_url}/api/v1/integrations/apply-access-changes",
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


def _extract_group_stt(group: AccessGroup) -> int | None:
    desc = group.description or ""
    m = re.match(r"^\s*\[STT\s+0*(\d+)(?:\s|\||\])", desc)
    return int(m.group(1)) if m else None


async def _find_person_by_macc(db: AsyncSession, raw_emp: str) -> Person | None:
    """Lookup Person by exact employee_no, then 8-digit zero-padded, then stripped leading zeros."""
    candidates = [raw_emp]
    if raw_emp.isdigit():
        padded = raw_emp.zfill(8)
        if padded not in candidates:
            candidates.append(padded)
        stripped = raw_emp.lstrip("0") or "0"
        if stripped not in candidates:
            candidates.append(stripped)
    for cand in candidates:
        p = await person_service.get_by_employee_no(db, cand)
        if p is not None:
            return p
    return None


@router.post("/apply-access-changes", dependencies=[Depends(require_csrf)])
async def apply_access_changes(
    body: ApplyAccessChangesIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    """Delta access-rights integration endpoint (e.g. Esign / ChangeRequest approval):

    1. Resolves each change row (MACC normalization + AccessGroup lookup by id/stt/name).
    2. Applies delta membership add/remove without overwriting other members in the group.
    3. When sync_to_devices=True, pushes/revokes ONLY the affected (person, device) pairs
       with full UNION doorRight across active groups, sequential per device and parallel across devices.
    """
    req_ref = (body.request_ref or "").strip() or None
    items = list(body.changes or [])

    if not items:
        return {
            "ok": True,
            "request_ref": req_ref,
            "summary": {
                "total_changes": 0,
                "persons_created": 0,
                "memberships_added": 0,
                "memberships_removed": 0,
                "memberships_unchanged": 0,
                "devices_targeted": 0,
                "device_ops_succeeded": 0,
                "device_ops_failed": 0,
            },
            "changes": [],
            "device_results": [],
            "message": "Không có thay đổi nào để áp dụng",
        }

    # 1. Load AccessGroups & doors upfront and validate ALL rows before writing anything
    all_groups = list((await db.execute(select(AccessGroup))).scalars().all())
    group_by_id: dict[int, AccessGroup] = {g.id: g for g in all_groups}
    group_by_lower_name: dict[str, AccessGroup] = {g.name.strip().lower(): g for g in all_groups}
    group_by_stt: dict[int, AccessGroup] = {}
    group_stt_map: dict[int, int | None] = {}
    for g in all_groups:
        stt_val = _extract_group_stt(g)
        group_stt_map[g.id] = stt_val
        if stt_val is not None and stt_val not in group_by_stt:
            group_by_stt[stt_val] = g

    door_rows = list((await db.execute(
        select(AccessGroupDoor.access_group_id, AccessGroupDoor.device_id)
    )).all())
    group_device_ids: dict[int, set[int]] = {}
    for gid, did in door_rows:
        group_device_ids.setdefault(int(gid), set()).add(int(did))

    validated_rows: list[tuple[int, AccessChangeItemIn, str, AccessGroup, int | None]] = []
    for idx, item in enumerate(items, start=1):
        raw_emp = (item.employee_no or "").strip()[:32]
        if not raw_emp:
            raise HTTPException(status_code=400, detail=f"Dòng #{idx}: employee_no là bắt buộc")

        grp: AccessGroup | None = None
        if item.access_group_id is not None:
            grp = group_by_id.get(int(item.access_group_id))
        elif item.stt is not None:
            grp = group_by_stt.get(int(item.stt)) or group_by_id.get(int(item.stt))
        elif item.access_group_name and item.access_group_name.strip():
            grp = group_by_lower_name.get(item.access_group_name.strip().lower())

        if grp is None:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Dòng #{idx}: không tìm thấy AccessGroup phù hợp "
                    f"(access_group_id={item.access_group_id}, stt={item.stt}, "
                    f"access_group_name={item.access_group_name!r})"
                ),
            )
        resolved_stt = group_stt_map.get(grp.id) if group_stt_map.get(grp.id) is not None else item.stt
        validated_rows.append((idx, item, raw_emp, grp, resolved_stt))

    # 2. Apply person resolution & delta membership updates in DB
    initial_group_sync_status: dict[int, str] = {
        g.id: access_group_service.resolve_sync_status(g) for g in all_groups
    }
    persons_cache: dict[str, Person] = {}
    persons_by_id: dict[int, Person] = {}
    touched_devices_by_person: dict[int, set[int]] = {}
    touched_groups: dict[int, AccessGroup] = {}
    group_membership_changed: dict[int, bool] = {}

    persons_created = 0
    memberships_added = 0
    memberships_removed = 0
    memberships_unchanged = 0
    change_outputs: list[dict[str, Any]] = []

    for idx, item, raw_emp, grp, resolved_stt in validated_rows:
        person = persons_cache.get(raw_emp)
        if person is None:
            person = await _find_person_by_macc(db, raw_emp)
            if person is not None:
                persons_cache[raw_emp] = person
                persons_cache[person.employee_no] = person

        person_created = False
        if person is None:
            if item.grant:
                if not body.auto_create_person:
                    raise HTTPException(
                        status_code=404,
                        detail=f"Dòng #{idx}: nhân sự employee_no='{raw_emp}' chưa tồn tại trong hệ thống",
                    )
                norm_emp = raw_emp.zfill(8) if (raw_emp.isdigit() and len(raw_emp) < 8) else raw_emp
                full_name = (item.full_name or "").strip()[:128] or f"NV {norm_emp}"
                person = await person_service.create_person(
                    db,
                    {"employee_no": norm_emp, "full_name": full_name, "status": "active"},
                )
                persons_cache[raw_emp] = person
                persons_cache[person.employee_no] = person
                person_created = True
                persons_created += 1
            else:
                norm_emp = raw_emp.zfill(8) if (raw_emp.isdigit() and len(raw_emp) < 8) else raw_emp
                memberships_unchanged += 1
                change_outputs.append({
                    "employee_no_input": raw_emp,
                    "employee_no": norm_emp,
                    "person_id": None,
                    "person_created": False,
                    "access_group_id": grp.id,
                    "access_group_name": grp.name,
                    "stt": resolved_stt,
                    "grant": False,
                    "action": "noop_person_not_found",
                    "membership_changed": False,
                })
                continue
        else:
            if item.grant and person.status == "inactive":
                person.status = "active"

        persons_by_id[person.id] = person
        touched_groups[grp.id] = grp

        existing_mem = (await db.execute(
            select(AccessGroupMember).where(
                AccessGroupMember.access_group_id == grp.id,
                AccessGroupMember.person_id == person.id,
            )
        )).scalar_one_or_none()

        membership_changed = False
        if item.grant:
            if existing_mem is None:
                db.add(AccessGroupMember(access_group_id=grp.id, person_id=person.id))
                action_str = "added"
                membership_changed = True
                memberships_added += 1
            else:
                action_str = "already_member"
                memberships_unchanged += 1
        else:
            if existing_mem is not None:
                await db.delete(existing_mem)
                action_str = "removed"
                membership_changed = True
                memberships_removed += 1
            else:
                action_str = "already_absent"
                memberships_unchanged += 1

        if membership_changed:
            group_membership_changed[grp.id] = True

        # Always record touched devices for valid rows (even when membership_changed=False) for idempotent retry
        dev_ids = group_device_ids.get(grp.id, set())
        if dev_ids:
            touched_devices_by_person.setdefault(person.id, set()).update(dev_ids)

        change_outputs.append({
            "employee_no_input": raw_emp,
            "employee_no": person.employee_no,
            "person_id": person.id,
            "person_created": person_created,
            "access_group_id": grp.id,
            "access_group_name": grp.name,
            "stt": resolved_stt,
            "grant": bool(item.grant),
            "action": action_str,
            "membership_changed": membership_changed,
        })

    await db.flush()

    # 3. Sync ONLY affected (person, device) pairs when sync_to_devices=True
    all_targeted_dev_ids = sorted({did for dset in touched_devices_by_person.values() for did in dset})
    device_results: list[dict[str, Any]] = []
    device_ops_succeeded = 0
    device_ops_failed = 0

    if body.sync_to_devices and all_targeted_dev_ids:
        devices_map = {
            d.id: d
            for d in (await db.execute(select(Device).where(Device.id.in_(all_targeted_dev_ids)))).scalars().all()
        }

        # Build work items BEFORE concurrency (never share AsyncSession across gather tasks)
        work_items: list[dict[str, Any]] = []
        for pid in sorted(touched_devices_by_person.keys()):
            person = persons_by_id[pid]
            await db.refresh(person, ["cards", "fingerprints"])
            snap = person_service._build_person_snapshot(person)
            rights = await person_service.get_person_device_rights(db, pid)
            for did in sorted(touched_devices_by_person[pid]):
                dev = devices_map.get(did)
                if dev is None:
                    continue
                entry = rights.get(did)
                if entry and entry["doors"]:
                    doors = sorted({int(d) for d in entry["doors"] if int(d) >= 1}) or [1]
                    plans = {d: str(entry["plans"].get(d, "1") or "1") for d in doors}
                    work_items.append({
                        "operation": "upsert_rights",
                        "person_id": pid,
                        "employee_no": person.employee_no,
                        "snap": snap,
                        "device": dev,
                        "doors": doors,
                        "plans": plans,
                    })
                else:
                    work_items.append({
                        "operation": "revoke_device",
                        "person_id": pid,
                        "employee_no": person.employee_no,
                        "snap": snap,
                        "device": dev,
                        "doors": [],
                        "plans": {},
                    })

        # Group work items by device so each device runs strictly sequentially under its own lock,
        # while up to 6 distinct devices run concurrently via Semaphore(6).
        items_by_dev: dict[int, list[dict[str, Any]]] = {}
        for wi in work_items:
            items_by_dev.setdefault(wi["device"].id, []).append(wi)

        sem = asyncio.Semaphore(6)

        async def _execute_device_queue(dev_id: int, queue: list[dict[str, Any]]) -> list[dict[str, Any]]:
            dev = devices_map[dev_id]
            out_rows: list[dict[str, Any]] = []
            async with sem:
                async with access_group_service.device_write_lock(dev):
                    if (getattr(dev, "status", None) or "").strip().lower() == "auth_error":
                        err_msg = dev.last_error or "HTTP 401 (auth_error)"
                        for wi in queue:
                            out_rows.append({
                                "employee_no": wi["employee_no"],
                                "person_id": wi["person_id"],
                                "device_id": dev.id,
                                "device_name": dev.name,
                                "operation": wi["operation"],
                                "doors": wi["doors"],
                                "ok": False,
                                "message": err_msg,
                                "_logs": [("integration_apply_auth_error", "failed", err_msg)],
                                "_tripped_auth": False,
                            })
                        return out_rows

                    adapter = device_service.adapter_for_device(dev)
                    for wi in queue:
                        op = wi["operation"]
                        snap = wi["snap"]
                        emp_no = wi["employee_no"]
                        if getattr(adapter, "auth_failed", False):
                            out_rows.append({
                                "employee_no": emp_no,
                                "person_id": wi["person_id"],
                                "device_id": dev.id,
                                "device_name": dev.name,
                                "operation": op,
                                "doors": wi["doors"],
                                "ok": False,
                                "message": "HTTP 401 (auth_error)",
                                "_logs": [("integration_apply", "failed", "HTTP 401")],
                                "_tripped_auth": True,
                            })
                            continue

                        if op == "upsert_rights":
                            res = await access_group_service._push_full_snapshot_with_adapter(
                                adapter,
                                dev,
                                snap,
                                door_rights=wi["doors"],
                                plan_map=wi["plans"],
                                default_plan=next(iter(wi["plans"].values()), "1"),
                                is_new_user=False,
                                action="integration_apply",
                            )
                            ok_flag = bool(res["ok"])
                            msg_txt = "OK" if ok_flag else "; ".join(
                                m for _, st_l, m in res["logs"] if st_l == "failed"
                            ) or "Push failed"
                            out_rows.append({
                                "employee_no": emp_no,
                                "person_id": wi["person_id"],
                                "device_id": dev.id,
                                "device_name": dev.name,
                                "operation": op,
                                "doors": wi["doors"],
                                "ok": ok_flag,
                                "message": msg_txt,
                                "_logs": res["logs"],
                                "_tripped_auth": bool(getattr(adapter, "auth_failed", False)),
                            })
                        else:
                            errors: list[str] = []
                            for card_no, _ in snap["cards"]:
                                if hasattr(adapter, "delete_card"):
                                    try:
                                        await adapter.delete_card(emp_no, card_no)
                                    except Exception as e:
                                        errors.append(f"card {card_no}: {e}")
                            if access_group_service._device_supports_face(dev) and hasattr(adapter, "delete_face"):
                                try:
                                    await adapter.delete_face(emp_no)
                                except Exception as e:
                                    errors.append(f"face: {e}")
                            rev_ok = False
                            try:
                                if hasattr(adapter, "delete_person"):
                                    rev_ok = bool(await adapter.delete_person(emp_no))
                            except Exception as e:
                                errors.append(f"user: {e}")
                            msg_txt = "OK" if rev_ok else ("; ".join(errors) or "Không xóa được trên thiết bị")
                            out_rows.append({
                                "employee_no": emp_no,
                                "person_id": wi["person_id"],
                                "device_id": dev.id,
                                "device_name": dev.name,
                                "operation": op,
                                "doors": [],
                                "ok": rev_ok,
                                "message": msg_txt,
                                "_logs": [("integration_revoke", "success" if rev_ok else "failed", msg_txt)],
                                "_tripped_auth": bool(getattr(adapter, "auth_failed", False)),
                            })
            return out_rows

        per_dev_batches = await asyncio.gather(
            *(_execute_device_queue(did, q) for did, q in sorted(items_by_dev.items()))
        )

        # Persist logs, auth_error flags, person & group sync status
        dev_ok_by_dev_id: dict[int, list[bool]] = {}
        person_ok_map: dict[int, bool] = {}
        person_dev_names: dict[int, list[str]] = {}
        tripped_devs: set[int] = set()

        for batch in per_dev_batches:
            for row in batch:
                did = row["device_id"]
                pid = row["person_id"]
                ok_flag = bool(row["ok"])
                if ok_flag:
                    device_ops_succeeded += 1
                else:
                    device_ops_failed += 1
                dev_ok_by_dev_id.setdefault(did, []).append(ok_flag)
                person_ok_map[pid] = person_ok_map.get(pid, True) and ok_flag
                person_dev_names.setdefault(pid, []).append(row["device_name"])
                if row.get("_tripped_auth"):
                    tripped_devs.add(did)
                for lact, lst, lmsg in row.get("_logs") or []:
                    db.add(PersonSyncLog(
                        device_id=did,
                        device_name=row["device_name"][:120],
                        person_id=pid,
                        employee_no=row["employee_no"],
                        action=lact,
                        status=lst,
                        message=(lmsg or "")[:2000],
                    ))
                device_results.append({
                    "employee_no": row["employee_no"],
                    "person_id": pid,
                    "device_id": did,
                    "device_name": row["device_name"],
                    "operation": row["operation"],
                    "doors": row["doors"],
                    "ok": ok_flag,
                    "message": row["message"],
                })

        for did in tripped_devs:
            dev = devices_map.get(did)
            if dev is not None:
                device_service.mark_device_auth_error(dev)
                db.add(dev)

        for pid, all_ok in person_ok_map.items():
            p = persons_by_id.get(pid)
            if p is not None:
                p.sync_status = "synced" if all_ok else "partial"
                p.sync_message = f"Delta sync ({req_ref or 'API'}): {', '.join(person_dev_names.get(pid, [])[:4])}"

        now = datetime.now(timezone.utc)
        for gid, grp in touched_groups.items():
            g_devs = group_device_ids.get(gid, set())
            g_outcomes = [ok for d in g_devs for ok in dev_ok_by_dev_id.get(d, [])]
            if not g_outcomes:
                continue
            g_ok = sum(1 for x in g_outcomes if x)
            g_fail = len(g_outcomes) - g_ok
            grp.last_applied_at = now
            if g_fail == 0:
                grp.last_apply_status = "success"
                grp.last_apply_message = f"Delta sync ({req_ref or 'API'}): {g_ok}/{len(g_outcomes)} tác vụ thiết bị thành công"
                # Keep all_applied if already all_applied; do not clear an unrelated prior to_be_applied
                if initial_group_sync_status.get(gid) == access_group_service.SYNC_STATUS_ALL_APPLIED:
                    grp.sync_status = access_group_service.SYNC_STATUS_ALL_APPLIED
            elif g_ok > 0:
                grp.last_apply_status = "partial"
                grp.sync_status = access_group_service.SYNC_STATUS_PARTIALLY_APPLIED
                grp.last_apply_message = f"Delta sync ({req_ref or 'API'}): {g_ok}/{len(g_outcomes)} thành công, {g_fail} lỗi"
            else:
                grp.last_apply_status = "failed"
                grp.sync_status = access_group_service.SYNC_STATUS_APPLY_FAILED
                grp.last_apply_message = f"Delta sync ({req_ref or 'API'}): thất bại ({g_fail} lỗi)"
    else:
        for gid, grp in touched_groups.items():
            if group_membership_changed.get(gid):
                grp.sync_status = access_group_service.SYNC_STATUS_TO_BE_APPLIED

    ok_top = True if not body.sync_to_devices else (device_ops_failed == 0)
    total_ops = device_ops_succeeded + device_ops_failed
    if body.sync_to_devices:
        msg = (
            f"Đã áp dụng {len(change_outputs)} thay đổi, "
            f"đồng bộ {device_ops_succeeded}/{total_ops} tác vụ thiết bị thành công"
            + (f" ({device_ops_failed} lỗi)" if device_ops_failed else "")
        )
    else:
        msg = f"Đã áp dụng {len(change_outputs)} thay đổi trong DB (không đẩy thiết bị)"

    await audit_service.log(
        db,
        current_user.username,
        "INTEGRATION_APPLY_ACCESS_CHANGES",
        "access_group",
        req_ref,
        (
            f"ref={req_ref or '-'} changes={len(change_outputs)} created={persons_created} "
            f"added={memberships_added} removed={memberships_removed} unchanged={memberships_unchanged} "
            f"sync={body.sync_to_devices} dev_ok={device_ops_succeeded} dev_fail={device_ops_failed}"
        ),
        _ip(request),
    )
    await db.commit()

    return {
        "ok": ok_top,
        "request_ref": req_ref,
        "summary": {
            "total_changes": len(change_outputs),
            "persons_created": persons_created,
            "memberships_added": memberships_added,
            "memberships_removed": memberships_removed,
            "memberships_unchanged": memberships_unchanged,
            "devices_targeted": len(all_targeted_dev_ids),
            "device_ops_succeeded": device_ops_succeeded,
            "device_ops_failed": device_ops_failed,
        },
        "changes": change_outputs,
        "device_results": device_results,
        "message": msg,
    }

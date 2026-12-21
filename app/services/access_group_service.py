import asyncio
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.device import Device
from app.models.person import Person
from app.models.person_sync_log import PersonSyncLog

logger = logging.getLogger("hik-access")

SYNC_STATUS_ALL_APPLIED = "all_applied"
SYNC_STATUS_TO_BE_APPLIED = "to_be_applied"
SYNC_STATUS_APPLY_FAILED = "apply_failed"
SYNC_STATUS_PARTIALLY_APPLIED = "partially_applied"
DIRTY_SYNC_STATUSES = (
    SYNC_STATUS_TO_BE_APPLIED,
    SYNC_STATUS_APPLY_FAILED,
    SYNC_STATUS_PARTIALLY_APPLIED,
)

MEMBER_MATCH_ALL_DOORS = "all_doors"
MEMBER_MATCH_ANY_DOOR = "any_door"
VALID_MEMBER_MATCH_MODES = (MEMBER_MATCH_ALL_DOORS, MEMBER_MATCH_ANY_DOOR)

# Per-device sequential locks (keyed by host:port) so concurrent jobs never overload uIP/0.9 controllers
_DEVICE_LOCKS: dict[str, asyncio.Lock] = {}
_ACTIVE_APPLY_DEVICE_IDS: set[int] = set()
_NON_FACE_MODEL_PREFIXES = ("DS-K260", "DS-K1A802", "DS-K280", "DS-K270")
MAX_APPLY_ERROR_DETAILS = 200


def _device_lock_key(device: Any) -> str:
    host = (getattr(device, "host", None) or "").strip()
    port = int(getattr(device, "port", None) or 80)
    return f"{host}:{port}"


def _get_device_lock(device: Device) -> asyncio.Lock:
    key = _device_lock_key(device)
    lock = _DEVICE_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _DEVICE_LOCKS[key] = lock
    return lock


def is_device_busy_applying(device_or_host: Any, port: int = 80) -> bool:
    """Return True if an Apply job currently holds the per-device lock for this controller.

    Used by background Poller (5s/60s) and `/doors` live polling (9s) to yield connections
    and avoid Digest Nonce table contention on uIP/0.9 controllers during bulk writes.
    """
    if device_or_host is None:
        return False
    if isinstance(device_or_host, int):
        return device_or_host in _ACTIVE_APPLY_DEVICE_IDS
    if isinstance(device_or_host, str):
        raw = device_or_host.strip()
        if not raw:
            return False
        if ":" in raw:
            lock = _DEVICE_LOCKS.get(raw)
            return bool(lock is not None and lock.locked())
        exact = _DEVICE_LOCKS.get(f"{raw}:{int(port or 80)}")
        if exact is not None and exact.locked():
            return True
        prefix = f"{raw}:"
        return any(k.startswith(prefix) and lk.locked() for k, lk in _DEVICE_LOCKS.items())
    dev_id = getattr(device_or_host, "id", None)
    if dev_id is not None and int(dev_id) in _ACTIVE_APPLY_DEVICE_IDS:
        return True
    key = _device_lock_key(device_or_host)
    lock = _DEVICE_LOCKS.get(key)
    return bool(lock is not None and lock.locked())


def _sync_action_label(action: str | None) -> str:
    act = (action or "").strip().lower()
    if act.endswith("_fingerprint") or act == "fingerprint":
        return "Vân tay"
    if act.endswith("_card") or act == "card":
        return "Thẻ từ"
    if act.endswith("_face") or act == "face":
        return "Khuôn mặt"
    if act.endswith("_revoke") or act == "revoke":
        return "Thu hồi quyền"
    if act.endswith("_user") or act == "user":
        return "Thông tin / Quyền cửa"
    return action or "Đồng bộ"


def _device_supports_face(device: Device) -> bool:
    """Fast local check to avoid wasted 404 FDLib requests on controllers without face cameras."""
    if getattr(device, "supports_face", None) is False:
        return False
    if getattr(device, "supports_face", None) is True:
        return True
    model = (getattr(device, "model", None) or "").strip().upper()
    if model and any(model.startswith(pref) for pref in _NON_FACE_MODEL_PREFIXES):
        return False
    return True


def resolve_member_match_mode(group: AccessGroup) -> str:
    raw = (getattr(group, "member_match_mode", None) or "").strip().lower()
    return MEMBER_MATCH_ANY_DOOR if raw == MEMBER_MATCH_ANY_DOOR else MEMBER_MATCH_ALL_DOORS


def _normalize_member_match_mode(value: Any) -> str:
    raw = str(value or MEMBER_MATCH_ALL_DOORS).strip().lower()
    if raw not in VALID_MEMBER_MATCH_MODES:
        raise ValueError(f"member_match_mode không hợp lệ: {value!r} (chỉ hỗ trợ 'all_doors' hoặc 'any_door')")
    return raw


def resolve_sync_status(group: AccessGroup) -> str:
    """Resolve canonical sync_status for an AccessGroup."""
    raw = (getattr(group, "sync_status", None) or "").strip().lower()
    if raw in (
        SYNC_STATUS_ALL_APPLIED,
        SYNC_STATUS_TO_BE_APPLIED,
        SYNC_STATUS_APPLY_FAILED,
        SYNC_STATUS_PARTIALLY_APPLIED,
    ):
        return raw
    last = (getattr(group, "last_apply_status", None) or "").strip().lower()
    if last == "success":
        return SYNC_STATUS_ALL_APPLIED
    if last == "partial":
        return SYNC_STATUS_PARTIALLY_APPLIED
    if last == "failed":
        return SYNC_STATUS_APPLY_FAILED
    return SYNC_STATUS_TO_BE_APPLIED


def sync_status_label(status_val: str) -> str:
    return {
        SYNC_STATUS_ALL_APPLIED: "All applied",
        SYNC_STATUS_TO_BE_APPLIED: "To be applied",
        SYNC_STATUS_APPLY_FAILED: "Apply failed",
        SYNC_STATUS_PARTIALLY_APPLIED: "Partially applied",
    }.get(status_val, "To be applied")


def format_schedule_template(plan_template_no: str | None) -> str:
    pno = str(plan_template_no or "1").strip() or "1"
    return "All-Day Authorized" if pno == "1" else f"Template #{pno}"


def _normalize_doors(doors: list) -> list[tuple[int, int]]:
    out: set[tuple[int, int]] = set()
    for item in doors or []:
        if isinstance(item, dict):
            did, dno = item.get("device_id"), item.get("door_no")
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            did, dno = item[0], item[1]
        else:
            continue
        try:
            did, dno = int(did), int(dno)
        except (TypeError, ValueError):
            continue
        if did > 0 and dno > 0:
            out.add((did, dno))
    return sorted(out)


async def get_group(db: AsyncSession, group_id: int) -> AccessGroup | None:
    return await db.get(AccessGroup, group_id)


async def get_group_doors(db: AsyncSession, group_id: int) -> list[AccessGroupDoor]:
    result = await db.execute(
        select(AccessGroupDoor).where(AccessGroupDoor.access_group_id == group_id)
        .order_by(AccessGroupDoor.device_id, AccessGroupDoor.door_no)
    )
    return list(result.scalars().all())


async def get_group_members(db: AsyncSession, group_id: int) -> list[Person]:
    result = await db.execute(
        select(Person).join(AccessGroupMember, AccessGroupMember.person_id == Person.id)
        .where(AccessGroupMember.access_group_id == group_id).order_by(Person.full_name)
    )
    return list(result.scalars().all())


def _group_sort_key(group: AccessGroup) -> tuple:
    desc = group.description or ""
    m = re.match(r"^\s*\[STT\s+(\d+)\b", desc)
    if m:
        return (0, int(m.group(1)), group.id)
    return (1, (group.name or "").lower(), group.id)


async def list_groups(db: AsyncSession) -> list[dict]:
    from app.services.factory_catalog import parse_door_labels

    groups = list((await db.execute(select(AccessGroup).order_by(AccessGroup.id))).scalars().all())
    groups.sort(key=_group_sort_key)
    door_rows = list((await db.execute(
        select(AccessGroupDoor.access_group_id, AccessGroupDoor.device_id, AccessGroupDoor.door_no)
        .order_by(AccessGroupDoor.access_group_id, AccessGroupDoor.device_id, AccessGroupDoor.door_no)
    )).all())
    devices = {d.id: d for d in (await db.execute(select(Device))).scalars().all()}
    device_labels_cache: dict[int, dict] = {}
    for did, dev in devices.items():
        device_labels_cache[did] = parse_door_labels(getattr(dev, "door_labels", None))

    door_counts: dict[int, int] = {}
    door_codes_map: dict[int, list[str]] = {}
    for gid, did, dno in door_rows:
        door_counts[gid] = door_counts.get(gid, 0) + 1
        entry = (device_labels_cache.get(did) or {}).get(str(dno)) or {}
        code = (entry.get("code") or "").strip()
        dname = (entry.get("name") or "").strip()
        if code and dname and entry.get("custom"):
            code = f"{code} — {dname}"
        elif not code:
            if dname:
                code = dname
            else:
                dev = devices.get(did)
                code = f"{dev.name}:C{dno}" if dev else f"#{did}:C{dno}"
        door_codes_map.setdefault(gid, []).append(code)

    member_rows = list((await db.execute(
        select(AccessGroupMember.access_group_id, Person.employee_no, Person.full_name)
        .join(Person, Person.id == AccessGroupMember.person_id)
    )).all())
    member_counts: dict[int, int] = {}
    member_search_map: dict[int, list[str]] = {}
    for gid, emp_no, full_name in member_rows:
        member_counts[gid] = member_counts.get(gid, 0) + 1
        member_search_map.setdefault(gid, []).append(f"{emp_no} {full_name}")

    out = []
    for g in groups:
        st = resolve_sync_status(g)
        codes = door_codes_map.get(g.id, [])
        out.append({
            "group": g,
            "door_count": door_counts.get(g.id, 0),
            "door_codes": codes,
            "door_codes_text": ", ".join(codes),
            "member_count": member_counts.get(g.id, 0),
            "member_search_text": " ".join(member_search_map.get(g.id, [])),
            "sync_status": st,
            "sync_status_label": sync_status_label(st),
            "schedule_template": format_schedule_template(g.plan_template_no),
            "member_match_mode": resolve_member_match_mode(g),
        })
    return out


async def get_group_details(db: AsyncSession, group_id: int) -> dict | None:
    group = await db.get(AccessGroup, group_id)
    if group is None:
        return None
    doors = await get_group_doors(db, group_id)
    members = await get_group_members(db, group_id)
    device_ids = {d.device_id for d in doors}
    devices: list[Device] = []
    if device_ids:
        devices = list((await db.execute(
            select(Device).where(Device.id.in_(device_ids)).order_by(Device.name)
        )).scalars().all())
    return {"group": group, "doors": doors, "members": members, "devices": devices}


async def _validate_doors(db: AsyncSession, doors: list[tuple[int, int]]) -> None:
    if not doors:
        return
    device_ids = {d for d, _ in doors}
    devices = {dev.id: dev for dev in (await db.execute(
        select(Device).where(Device.id.in_(device_ids))
    )).scalars().all()}
    for device_id, door_no in doors:
        dev = devices.get(device_id)
        if dev is None:
            raise ValueError(f"Thiết bị #{device_id} không tồn tại")
        if dev.door_count <= 0:
            if door_no != 1:
                raise ValueError(f"Thiết bị {dev.name} chỉ hỗ trợ cửa mặc định 1 (T&A)")
        elif door_no < 1 or door_no > dev.door_count:
            raise ValueError(f"Cửa {door_no} không hợp lệ trên {dev.name} (1..{dev.door_count})")


async def _validate_members(db: AsyncSession, person_ids: list[int]) -> list[int]:
    ids = sorted({int(p) for p in person_ids or [] if str(p).strip() not in ("", "None")})
    if not ids:
        return []
    found = set((await db.execute(select(Person.id).where(Person.id.in_(ids)))).scalars().all())
    missing = [i for i in ids if i not in found]
    if missing:
        raise ValueError(f"Người dùng không tồn tại: {missing}")
    return ids


async def create_group(db: AsyncSession, data: dict) -> AccessGroup:
    name = (data.get("name") or "").strip()
    if not name:
        raise ValueError("Tên nhóm là bắt buộc")
    existing = (await db.execute(select(AccessGroup).where(AccessGroup.name == name))).scalar_one_or_none()
    if existing is not None:
        raise ValueError("Tên nhóm đã tồn tại")
    doors = _normalize_doors(data.get("doors") or [])
    await _validate_doors(db, doors)
    member_ids = await _validate_members(db, data.get("member_ids") or [])
    group = AccessGroup(
        name=name,
        description=(data.get("description") or "").strip() or None,
        is_active=bool(data.get("is_active", True)),
        plan_template_no=str(data.get("plan_template_no") or "1").strip() or "1",
        sync_status=SYNC_STATUS_TO_BE_APPLIED,
        member_match_mode=_normalize_member_match_mode(data.get("member_match_mode")),
    )
    db.add(group)
    await db.flush()
    for device_id, door_no in doors:
        db.add(AccessGroupDoor(access_group_id=group.id, device_id=device_id, door_no=door_no))
    for pid in member_ids:
        db.add(AccessGroupMember(access_group_id=group.id, person_id=pid))
    await db.flush()
    await db.refresh(group)
    return group


async def update_group(db: AsyncSession, group_id: int, data: dict) -> AccessGroup | None:
    group = await db.get(AccessGroup, group_id)
    if group is None:
        return None
    if "name" in data:
        name = (data.get("name") or "").strip()
        if not name:
            raise ValueError("Tên nhóm là bắt buộc")
        conflict = (await db.execute(
            select(AccessGroup).where(AccessGroup.name == name, AccessGroup.id != group_id)
        )).scalar_one_or_none()
        if conflict is not None:
            raise ValueError("Tên nhóm đã tồn tại")
        group.name = name
    if "description" in data:
        group.description = (data.get("description") or "").strip() or None
    if "is_active" in data:
        group.is_active = bool(data.get("is_active"))
    if "plan_template_no" in data:
        group.plan_template_no = str(data.get("plan_template_no") or "1").strip() or "1"
    if "member_match_mode" in data and data.get("member_match_mode") is not None:
        group.member_match_mode = _normalize_member_match_mode(data.get("member_match_mode"))
    if "doors" in data:
        doors = _normalize_doors(data.get("doors") or [])
        await _validate_doors(db, doors)
        await db.execute(delete(AccessGroupDoor).where(AccessGroupDoor.access_group_id == group_id))
        for device_id, door_no in doors:
            db.add(AccessGroupDoor(access_group_id=group_id, device_id=device_id, door_no=door_no))
    if "member_ids" in data:
        member_ids = await _validate_members(db, data.get("member_ids") or [])
        await db.execute(delete(AccessGroupMember).where(AccessGroupMember.access_group_id == group_id))
        for pid in member_ids:
            db.add(AccessGroupMember(access_group_id=group_id, person_id=pid))
    if any(k in data for k in ("name", "is_active", "plan_template_no", "doors", "member_ids")):
        group.sync_status = SYNC_STATUS_TO_BE_APPLIED
    await db.flush()
    await db.refresh(group)
    return group


async def delete_group(db: AsyncSession, group_id: int) -> bool:
    group = await db.get(AccessGroup, group_id)
    if group is None:
        return False
    await db.execute(delete(AccessGroupDoor).where(AccessGroupDoor.access_group_id == group_id))
    await db.execute(delete(AccessGroupMember).where(AccessGroupMember.access_group_id == group_id))
    await db.delete(group)
    await db.flush()
    return True


async def delete_groups_bulk(db: AsyncSession, group_ids: list[int]) -> dict:
    ids = sorted({int(i) for i in (group_ids or []) if str(i).strip().isdigit()})
    if not ids:
        raise ValueError("Chưa chọn nhóm nào để xóa")
    groups = list((await db.execute(select(AccessGroup).where(AccessGroup.id.in_(ids)))).scalars().all())
    deleted_ids: list[int] = []
    deleted_names: list[str] = []
    for g in groups:
        deleted_ids.append(g.id)
        deleted_names.append(g.name)
        await db.execute(delete(AccessGroupDoor).where(AccessGroupDoor.access_group_id == g.id))
        await db.execute(delete(AccessGroupMember).where(AccessGroupMember.access_group_id == g.id))
        await db.delete(g)
    await db.flush()
    return {
        "deleted": len(deleted_ids),
        "deleted_ids": deleted_ids,
        "deleted_names": deleted_names,
    }


async def add_members(db: AsyncSession, group_id: int, person_ids: list[int]) -> int:
    group = await db.get(AccessGroup, group_id)
    if group is None:
        raise ValueError("Nhóm không tồn tại")
    ids = await _validate_members(db, person_ids)
    existing = set((await db.execute(
        select(AccessGroupMember.person_id).where(AccessGroupMember.access_group_id == group_id)
    )).scalars().all())
    added = 0
    for pid in ids:
        if pid in existing:
            continue
        db.add(AccessGroupMember(access_group_id=group_id, person_id=pid))
        added += 1
    if added > 0:
        group.sync_status = SYNC_STATUS_TO_BE_APPLIED
    await db.flush()
    return added


async def remove_members_bulk(db: AsyncSession, group_id: int, person_ids: list[int]) -> int:
    ids = sorted({int(i) for i in (person_ids or []) if str(i).strip().isdigit()})
    if not ids:
        return 0
    rows = list((await db.execute(
        select(AccessGroupMember).where(
            AccessGroupMember.access_group_id == group_id,
            AccessGroupMember.person_id.in_(ids),
        )
    )).scalars().all())
    for row in rows:
        await db.delete(row)
    if rows:
        group = await db.get(AccessGroup, group_id)
        if group is not None:
            group.sync_status = SYNC_STATUS_TO_BE_APPLIED
    await db.flush()
    return len(rows)


async def remove_member(db: AsyncSession, group_id: int, person_id: int) -> bool:
    row = (await db.execute(
        select(AccessGroupMember).where(
            AccessGroupMember.access_group_id == group_id,
            AccessGroupMember.person_id == person_id,
        )
    )).scalar_one_or_none()
    if row is None:
        return False
    await db.delete(row)
    group = await db.get(AccessGroup, group_id)
    if group is not None:
        group.sync_status = SYNC_STATUS_TO_BE_APPLIED
    await db.flush()
    return True


def _parse_existing_user_rights(user_dict: dict[str, Any], max_doors: int = 0) -> tuple[list[int], dict[int, str]]:
    """Extract sorted door list and per-door planTemplateNo map from a device UserInfo dict."""
    from app.services.device_import_service import parse_user_door_rights

    doors, default_plan = parse_user_door_rights(user_dict, max_doors=max_doors)
    plans: dict[int, str] = {d: default_plan for d in doors}
    right_plan = user_dict.get("RightPlan")
    if isinstance(right_plan, dict):
        right_plan = [right_plan]
    if isinstance(right_plan, list):
        for rp in right_plan:
            if not isinstance(rp, dict):
                continue
            try:
                dno = int(rp.get("doorNo") or 0)
            except (TypeError, ValueError):
                dno = 0
            pno = str(rp.get("planTemplateNo") or "").strip()
            if dno in plans and pno and pno != "0":
                plans[dno] = pno
    return doors, plans


def _validity_matches(person_snap: dict[str, Any], existing_user: dict[str, Any]) -> bool:
    valid = existing_user.get("Valid") if isinstance(existing_user.get("Valid"), dict) else {}
    if valid.get("enable") is False:
        return False
    v_start = person_snap.get("v_start")
    v_end = person_snap.get("v_end")
    if v_start:
        ex_b = str(valid.get("beginTime") or "").strip()[:19]
        if ex_b and ex_b != str(v_start)[:19]:
            return False
    if v_end:
        ex_e = str(valid.get("endTime") or "").strip()[:19]
        if ex_e and ex_e != str(v_end)[:19]:
            return False
    return True


async def _push_full_snapshot_with_adapter(
    adapter: Any,
    device: Device,
    snap: dict[str, Any],
    door_rights: list[int],
    plan_map: dict[int, str],
    default_plan: str,
    *,
    is_new_user: bool = False,
    action: str = "apply_group",
) -> dict[str, Any]:
    """Push UserInfo + Cards + Face (if supported) + Fingerprints using a shared adapter instance."""
    emp_no = snap["employee_no"]
    full_name = snap["full_name"]
    v_start = snap["v_start"]
    v_end = snap["v_end"]
    pin = snap["pin"]
    gender = snap["gender"]
    cards = snap["cards"]
    fingerprints = snap["fingerprints"]
    face_bytes = snap["face_bytes"]
    face_filename = snap["face_filename"]
    has_face_path = snap["has_face_path"]

    failures = 0
    skipped = 0
    logs: list[tuple[str, str, str]] = []

    user_ok = False
    try:
        if is_new_user:
            user_ok = await adapter.create_person(
                emp_no, full_name,
                validity_start=v_start, validity_end=v_end,
                door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                pin=pin, gender=gender,
            )
            if not user_ok:
                user_ok = await adapter.update_person(
                    emp_no, full_name,
                    validity_start=v_start, validity_end=v_end,
                    door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                    pin=pin, gender=gender,
                )
            msg = f"user {'created' if user_ok else 'create failed'} (doors {','.join(map(str, door_rights))})"
        else:
            user_ok = await adapter.update_person(
                emp_no, full_name,
                validity_start=v_start, validity_end=v_end,
                door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                pin=pin, gender=gender,
            )
            if not user_ok:
                user_ok = await adapter.create_person(
                    emp_no, full_name,
                    validity_start=v_start, validity_end=v_end,
                    door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                    pin=pin, gender=gender,
                )
                msg = f"user {'created' if user_ok else 'create failed'} (doors {','.join(map(str, door_rights))})"
            else:
                msg = f"user updated (doors {','.join(map(str, door_rights))})"
    except Exception as e:
        user_ok = False
        msg = f"user error: {e}"

    if user_ok:
        logs.append((f"{action}_user", "success", msg))
    else:
        ad_err = getattr(adapter, "last_error", None)
        if ad_err and ad_err not in msg:
            msg = f"{msg} — {ad_err}"
        failures += 1
        logs.append((f"{action}_user", "failed", msg))

    if user_ok:
        for card_no, card_type in cards:
            try:
                card_ok = await adapter.set_card(
                    emp_no, card_no, card_type or "normalCard",
                    full_name=full_name, validity_start=v_start, validity_end=v_end,
                    door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                    pin=pin, gender=gender,
                )
                cmsg = f"card {card_no} {'synced' if card_ok else 'failed'}"
                if not card_ok:
                    ad_err = getattr(adapter, "last_error", None)
                    if ad_err and ad_err not in cmsg:
                        cmsg = f"{cmsg} — {ad_err}"
            except Exception as e:
                card_ok = False
                cmsg = f"card {card_no} error: {e}"
            if card_ok:
                logs.append((f"{action}_card", "success", cmsg))
            else:
                failures += 1
                logs.append((f"{action}_card", "failed", cmsg))

    if user_ok and has_face_path and _device_supports_face(device):
        if face_bytes and hasattr(adapter, "upload_face_detailed"):
            try:
                face_res = await adapter.upload_face_detailed(
                    emp_no, image_bytes=face_bytes, filename=face_filename,
                )
            except Exception as e:
                face_res = {"ok": False, "skipped": False, "message": str(e)}
            fstatus = "success" if face_res.get("ok") else ("skipped" if face_res.get("skipped") else "failed")
            logs.append((f"{action}_face", fstatus, face_res.get("message") or fstatus))
            if fstatus == "skipped":
                skipped += 1
            elif fstatus == "failed":
                failures += 1
        elif not face_bytes:
            skipped += 1

    if user_ok and fingerprints and hasattr(adapter, "push_user_fingerprint"):
        reader_nos = sorted({r for d in door_rights for r in (2 * d - 1, 2 * d)}) if device.door_count > 1 else [1]
        for fno, ftype, tdata in fingerprints:
            try:
                fp_res = await adapter.push_user_fingerprint(
                    emp_no, fno, tdata,
                    card_reader_nos=reader_nos,
                    finger_type=ftype or "normalFP",
                )
            except Exception as e:
                fp_res = {"ok": False, "skipped": False, "message": str(e)}
            fp_status = "success" if fp_res.get("ok") else ("skipped" if fp_res.get("skipped") else "failed")
            logs.append((f"{action}_fingerprint", fp_status, fp_res.get("message") or fp_status))
            if fp_status == "skipped":
                skipped += 1
            elif fp_status == "failed":
                failures += 1

    return {"ok": failures == 0, "failures": failures, "skipped": skipped, "logs": logs}


async def _execute_device_centric_apply(
    db: AsyncSession,
    target_groups: list[AccessGroup],
    *,
    only_changes: bool = True,
    device_ids: list[int] | None = None,
    actor: str = "",
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
    cancel_event: asyncio.Event | None = None,
    scoped_group_selection: bool = False,
    requested_group_ids: list[int] | None = None,
) -> dict[str, Any]:
    """Device-centric Smart Delta Apply engine.

    - Aggregates affected devices across all `target_groups` so each person is processed AT MOST ONCE
      per device with the full UNION of door rights from ALL active Access Groups in DB.
    - When `scoped_group_selection=True` (specific group subset ticked on a shared controller),
      only members of `target_groups` are queued for push (still receiving their full UNION door
      rights across all active groups), while non-target-group members are only touched if they
      still hold stale doors from `target_groups` (revoked via 1 fast `UserInfo/Modify`).
    - When `only_changes=True` (Smart Delta), scans existing users once per device (`fetch_persons`) to:
      1) Skip unchanged persons (0 write calls),
      2) Issue 1 `UserInfo/Modify` for door-right-only updates (plus only newly added readers' FPs on multi-door),
      3) Full push only for new/pending/missing-credential persons,
      4) Revoke doors (or delete user) for DB-managed persons removed from target groups.
    - Runs up to 6 distinct devices concurrently while keeping strict per-device sequential locking (`uIP/0.9`).
    """
    from app.services import device_service, person_service

    def _emit(payload: dict[str, Any]) -> None:
        if progress_cb is not None:
            try:
                progress_cb(payload)
            except Exception:
                pass

    target_gids = [g.id for g in target_groups]
    target_gid_set = set(target_gids)
    requested_gid_set = set(requested_group_ids) if requested_group_ids else set(target_gids)
    if not target_gids:
        return {
            "group_results": [],
            "device_results": [],
            "updated_count": 0,
            "unchanged_skipped_count": 0,
            "revoked_count": 0,
            "failed_count": 0,
            "aborted_count": 0,
            "error_details": [],
            "cancelled": False,
        }

    # 1. Load doors & members for target groups
    t_door_rows = list((await db.execute(
        select(AccessGroupDoor.access_group_id, AccessGroupDoor.device_id, AccessGroupDoor.door_no)
        .where(AccessGroupDoor.access_group_id.in_(target_gids))
    )).all())
    t_member_rows = list((await db.execute(
        select(AccessGroupMember.access_group_id, AccessGroupMember.person_id)
        .where(AccessGroupMember.access_group_id.in_(target_gids))
    )).all())

    group_doors_map: dict[int, dict[int, list[int]]] = {gid: {} for gid in target_gids}
    target_doors_by_device: dict[int, set[int]] = {}
    for gid, did, dno in t_door_rows:
        did_i, dno_i = int(did), int(dno)
        if device_ids and did_i not in device_ids:
            continue
        group_doors_map[gid].setdefault(did_i, []).append(dno_i)
        target_doors_by_device.setdefault(did_i, set()).add(dno_i)

    group_member_pids: dict[int, set[int]] = {gid: set() for gid in target_gids}
    for gid, pid in t_member_rows:
        group_member_pids[gid].add(int(pid))

    affected_dev_ids = sorted(target_doors_by_device.keys())
    if not affected_dev_ids:
        empty_results = []
        for g in target_groups:
            empty_results.append({
                "group_id": g.id, "group_name": g.name, "status": "no_doors", "ok": False,
                "message": "Nhóm chưa có cửa thiết bị nào", "devices": [],
                "members": len(group_member_pids[g.id]), "ok_count": 0, "failed": 0,
            })
        return {
            "group_results": empty_results,
            "device_results": [],
            "updated_count": 0,
            "unchanged_skipped_count": 0,
            "revoked_count": 0,
            "failed_count": 0,
            "aborted_count": 0,
            "error_details": [],
            "cancelled": False,
        }

    devices_map = {
        d.id: d
        for d in (await db.execute(select(Device).where(Device.id.in_(affected_dev_ids)))).scalars().all()
    }

    # 2. Compute COMPLETE desired rights UNION across ALL active Access Groups on affected devices
    all_active_group_doors_rows = list((await db.execute(
        select(AccessGroupDoor.device_id, AccessGroup.id)
        .join(AccessGroup, AccessGroup.id == AccessGroupDoor.access_group_id)
        .where(
            AccessGroupDoor.device_id.in_(affected_dev_ids),
            AccessGroup.is_active.is_(True),
        )
    )).all())
    all_active_gids_by_dev: dict[int, set[int]] = {did: set() for did in affected_dev_ids}
    for did, gid in all_active_group_doors_rows:
        all_active_gids_by_dev[int(did)].add(int(gid))

    all_active_rights_rows = list((await db.execute(
        select(
            AccessGroupDoor.device_id,
            AccessGroupDoor.door_no,
            AccessGroup.plan_template_no,
            AccessGroupMember.person_id,
            AccessGroup.id,
        )
        .join(AccessGroup, AccessGroup.id == AccessGroupDoor.access_group_id)
        .join(AccessGroupMember, AccessGroupMember.access_group_id == AccessGroup.id)
        .where(
            AccessGroupDoor.device_id.in_(affected_dev_ids),
            AccessGroup.is_active.is_(True),
        )
    )).all())

    # If a specific inactive group was explicitly requested via group_ids, still include its rows if present
    active_desired_by_dev_pid: dict[int, dict[int, dict[str, Any]]] = {did: {} for did in affected_dev_ids}
    needed_pids: set[int] = set()
    for did, dno, plan_no, pid, gid in all_active_rights_rows:
        did_i, dno_i, pid_i = int(did), int(dno), int(pid)
        rec = active_desired_by_dev_pid[did_i].setdefault(pid_i, {"doors": set(), "plans": {}, "group_ids": set()})
        rec["doors"].add(dno_i)
        rec["plans"].setdefault(dno_i, str(plan_no or "1"))
        rec["group_ids"].add(int(gid))
        needed_pids.add(pid_i)

    for g in target_groups:
        needed_pids.update(group_member_pids[g.id])
        if not g.is_active:
            for did_i, dnos in group_doors_map[g.id].items():
                for pid_i in group_member_pids[g.id]:
                    rec = active_desired_by_dev_pid[did_i].setdefault(pid_i, {"doors": set(), "plans": {}, "group_ids": set()})
                    for dno_i in dnos:
                        rec["doors"].add(dno_i)
                        rec["plans"].setdefault(dno_i, str(g.plan_template_no or "1"))
                    rec["group_ids"].add(g.id)

    # Load all persons needed + full known DB employee_no map (for safe revocation)
    persons_by_id: dict[int, Person] = {}
    if needed_pids:
        for p in (await db.execute(select(Person).where(Person.id.in_(list(needed_pids))))).scalars().all():
            persons_by_id[p.id] = p

    all_db_emp_rows = list((await db.execute(select(Person.id, Person.employee_no))).all())
    db_emp_to_pid: dict[str, int] = {str(eno).strip(): int(pid) for pid, eno in all_db_emp_rows if eno}
    pid_to_emp: dict[int, str] = {int(pid): str(eno).strip() for pid, eno in all_db_emp_rows if eno}

    # Build immutable person snapshots BEFORE asyncio.gather (never touch AsyncSession across tasks)
    snaps_by_pid: dict[int, dict[str, Any]] = {}
    sync_status_by_pid: dict[int, str] = {}
    for pid, p in persons_by_id.items():
        snaps_by_pid[pid] = person_service._build_person_snapshot(p)
        sync_status_by_pid[pid] = (p.sync_status or "pending").strip().lower()

    # Build per-device execution plan
    device_plans: list[dict[str, Any]] = []
    total_ops = 0
    for did in affected_dev_ids:
        dev = devices_map.get(did)
        if dev is None:
            continue
        scoped_for_dev = bool(
            scoped_group_selection and (all_active_gids_by_dev.get(did, set()) - requested_gid_set)
        )
        desired_by_emp: dict[str, dict[str, Any]] = {}
        other_desired_by_emp: dict[str, dict[str, Any]] = {}
        for pid, r in active_desired_by_dev_pid.get(did, {}).items():
            snap = snaps_by_pid.get(pid)
            if snap is None:
                continue
            emp_no = snap["employee_no"]
            doors_sorted = sorted({d for d in r["doors"] if d >= 1}) or [1]
            plans_map = {d: str(r["plans"].get(d, "1") or "1") for d in doors_sorted}
            entry_obj = {
                "person_id": pid,
                "snap": snap,
                "doors": doors_sorted,
                "plans": plans_map,
                "default_plan": next(iter(plans_map.values()), "1"),
                "sync_status": sync_status_by_pid.get(pid, "pending"),
                "group_ids": set(r["group_ids"]),
            }
            if scoped_for_dev and not (entry_obj["group_ids"] & target_gid_set):
                other_desired_by_emp[emp_no] = entry_obj
            else:
                desired_by_emp[emp_no] = entry_obj
        # Only execute devices that either have desired users OR target doors (for possible revocation)
        dev_plan = {
            "device": dev,
            "device_id": dev.id,
            "device_name": dev.name,
            "host": dev.host,
            "target_doors": sorted(target_doors_by_device.get(did, set())),
            "desired_by_emp": desired_by_emp,
            "other_desired_by_emp": other_desired_by_emp,
            "scoped_for_dev": scoped_for_dev,
        }
        device_plans.append(dev_plan)
        total_ops += max(1, len(desired_by_emp))

    _emit({
        "type": "plan_ready",
        "total_groups": len(target_groups),
        "total_devices": len(device_plans),
        "total_operations": total_ops,
        "current_step": f"Chuẩn bị đồng bộ {len(target_groups)} nhóm trên {len(device_plans)} thiết bị...",
        "devices": [
            {
                "device_id": dp["device_id"],
                "device_name": dp["device_name"],
                "host": dp["host"],
                "status": "pending",
                "total_users": len(dp["desired_by_emp"]),
                "processed_users": 0,
                "updated": 0,
                "unchanged_skipped": 0,
                "revoked": 0,
                "failed": 0,
                "elapsed_ms": 0,
                "message": "Đang chờ...",
            }
            for dp in device_plans
        ],
    })

    sem = asyncio.Semaphore(6)
    total_dev_count = len(device_plans)

    async def _run_one_device(dev_idx: int, dp: dict[str, Any]) -> dict[str, Any]:
        dev: Device = dp["device"]
        dev_id = dev.id
        dev_name = dev.name
        desired_by_emp: dict[str, dict[str, Any]] = dp["desired_by_emp"]
        other_desired_by_emp: dict[str, dict[str, Any]] = dp.get("other_desired_by_emp") or {}
        target_door_set: set[int] = set(dp["target_doors"])
        t0 = time.perf_counter()

        emp_outcomes: dict[str, bool] = {}  # emp_no -> ok
        pending_logs: list[tuple[int | None, str | None, str, str, str]] = []
        dev_error_details: list[dict[str, Any]] = []
        updated = 0
        unchanged_skipped = 0
        revoked = 0
        failed = 0
        processed = 0
        tripped_auth_error = False
        cancelled_here = False
        dev_message = ""

        def _record_error(emp_no: str, full_name: str, step_label: str, reason: str) -> None:
            clean_reason = (reason or "Lỗi không xác định").strip()[:500]
            clean_name = (full_name or emp_no or "--").strip()
            err_item = {
                "device_id": dev_id,
                "device_name": dev_name,
                "employee_no": emp_no or "--",
                "full_name": clean_name,
                "step": step_label,
                "message": clean_reason,
                "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
            }
            if len(dev_error_details) < MAX_APPLY_ERROR_DETAILS:
                dev_error_details.append(err_item)
            _emit({
                "type": "step",
                "device_id": dev_id,
                "device_name": dev_name,
                "log_level": "danger",
                "log_text": f"{dev_name} — NV {err_item['employee_no']} ({clean_name}): [{step_label}] {clean_reason}",
                "error_detail": err_item,
            })

        async with sem:
            async with _get_device_lock(dev):
                _ACTIVE_APPLY_DEVICE_IDS.add(dev_id)
                try:
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled_here = True
                        dev_message = "Đã dừng trước khi chạy"
                        _emit({
                            "type": "device_update",
                            "device_id": dev_id,
                            "device_name": dev_name,
                            "status": "cancelled",
                            "elapsed_ms": int((time.perf_counter() - t0) * 1000),
                            "message": dev_message,
                        })
                        return {
                            "device": dev, "device_id": dev_id, "device_name": dev_name,
                            "doors": sorted(target_door_set),
                            "updated": 0, "unchanged_skipped": 0, "revoked": 0, "failed": 0,
                            "unprocessed": len(desired_by_emp),
                            "ok_count": 0, "emp_outcomes": emp_outcomes, "logs": pending_logs,
                            "error_details": dev_error_details,
                            "tripped_auth_error": False, "cancelled": True, "message": dev_message,
                        }

                    if (getattr(dev, "status", None) or "").strip().lower() == "auth_error":
                        failed = max(1, len(desired_by_emp))
                        for eno in desired_by_emp:
                            emp_outcomes[eno] = False
                        dev_message = dev.last_error or "HTTP 401 (auth_error — Circuit Breaker đang bật)"
                        _record_error("--", f"Toàn bộ thiết bị ({len(desired_by_emp)} NV)", "Kết nối / Xác thực", dev_message)
                        _emit({
                            "type": "device_update",
                            "device_id": dev_id, "device_name": dev_name, "status": "failed",
                            "total_users": len(desired_by_emp), "processed_users": len(desired_by_emp),
                            "failed": failed, "elapsed_ms": int((time.perf_counter() - t0) * 1000),
                            "message": dev_message,
                            "current_step": f"Bỏ qua {dev_name}: lỗi xác thực 401",
                            "log_level": "danger", "log_text": dev_message,
                        })
                        return {
                            "device": dev, "device_id": dev_id, "device_name": dev_name,
                            "doors": sorted(target_door_set),
                            "updated": 0, "unchanged_skipped": 0, "revoked": 0, "failed": failed,
                            "unprocessed": 0,
                            "ok_count": 0, "emp_outcomes": emp_outcomes, "logs": pending_logs,
                            "error_details": dev_error_details,
                            "tripped_auth_error": False, "cancelled": False, "message": dev_message,
                        }

                    adapter = device_service.adapter_for_device(dev)

                    # Step 1: Fast read-only scan of existing users on device (1 batched search)
                    existing_map: dict[str, dict[str, Any]] | None = None
                    if hasattr(adapter, "fetch_persons"):
                        _emit({
                            "type": "device_update",
                            "device_id": dev_id, "device_name": dev_name, "status": "scanning",
                            "current_step": f"Đang kiểm tra {dev_name} ({dev_idx}/{total_dev_count} thiết bị) — đối chiếu {len(desired_by_emp)} nhân sự...",
                            "message": f"Đang đọc danh sách hiện có trên {dev_name}...",
                        })
                        try:
                            raw_users = await asyncio.wait_for(adapter.fetch_persons(), timeout=45.0)
                            if getattr(adapter, "auth_failed", False):
                                tripped_auth_error = True
                            elif not getattr(adapter, "last_error", None) and isinstance(raw_users, list):
                                existing_map = {
                                    str(u.get("employeeNo") or "").strip(): u
                                    for u in raw_users
                                    if isinstance(u, dict) and str(u.get("employeeNo") or "").strip()
                                }
                        except Exception as e:
                            if getattr(adapter, "auth_failed", False):
                                tripped_auth_error = True
                            else:
                                logger.debug("Smart delta pre-scan on %s failed (%s); falling back to direct push", dev_name, e)
                                existing_map = None

                    if tripped_auth_error:
                        failed = max(1, len(desired_by_emp))
                        for eno in desired_by_emp:
                            emp_outcomes[eno] = False
                        dev_message = "HTTP 401 — Lỗi xác thực (Circuit Breaker đã kích hoạt)"
                        _record_error("--", f"Toàn bộ thiết bị ({len(desired_by_emp)} NV)", "Kết nối / Xác thực", dev_message)
                        _emit({
                            "type": "device_update",
                            "device_id": dev_id, "device_name": dev_name, "status": "failed",
                            "total_users": len(desired_by_emp), "processed_users": len(desired_by_emp),
                            "failed": failed, "elapsed_ms": int((time.perf_counter() - t0) * 1000),
                            "message": dev_message,
                            "log_level": "danger", "log_text": dev_message,
                        })
                        return {
                            "device": dev, "device_id": dev_id, "device_name": dev_name,
                            "doors": sorted(target_door_set),
                            "updated": 0, "unchanged_skipped": 0, "revoked": 0, "failed": failed,
                            "unprocessed": 0,
                            "ok_count": 0, "emp_outcomes": emp_outcomes, "logs": pending_logs,
                            "error_details": dev_error_details,
                            "tripped_auth_error": True, "cancelled": False, "message": dev_message,
                        }

                    # Determine revoke candidates:
                    # 1) DB-managed users on device who are ONLY in non-target groups (scoped apply) yet
                    #    still hold stale doors from `target_door_set` not in their desired doors ->
                    #    revoke back to their desired doors (1 fast UserInfo/Modify).
                    # 2) DB-managed users on device holding target doors who belong to NO active group on device.
                    revoke_candidates: list[tuple[str, dict[str, Any], list[int], dict[int, str], dict[str, Any] | None]] = []
                    if existing_map is not None:
                        for ex_emp, ex_user in sorted(existing_map.items()):
                            if ex_emp in desired_by_emp:
                                continue
                            if ex_emp in other_desired_by_emp:
                                other_entry = other_desired_by_emp[ex_emp]
                                ex_doors, ex_plans = _parse_existing_user_rights(ex_user, max_doors=dev.door_count)
                                other_desired_set = set(other_entry["doors"])
                                stale_target_doors = (set(ex_doors) & target_door_set) - other_desired_set
                                if stale_target_doors:
                                    revoke_candidates.append((
                                        ex_emp,
                                        ex_user,
                                        list(other_entry["doors"]),
                                        dict(other_entry["plans"]),
                                        other_entry["snap"],
                                    ))
                                continue
                            if ex_emp not in db_emp_to_pid:
                                continue
                            ex_doors, ex_plans = _parse_existing_user_rights(ex_user, max_doors=dev.door_count)
                            if not (set(ex_doors) & target_door_set):
                                continue
                            remaining_doors = sorted(set(ex_doors) - target_door_set)
                            revoke_candidates.append((ex_emp, ex_user, remaining_doors, ex_plans, None))

                    total_for_dev = len(desired_by_emp) + len(revoke_candidates)
                    _emit({
                        "type": "device_update",
                        "device_id": dev_id, "device_name": dev_name, "status": "applying",
                        "total_users": total_for_dev,
                        "processed_users": 0,
                        "message": f"Đang đồng bộ {len(desired_by_emp)} nhân sự" + (f" & thu hồi {len(revoke_candidates)}" if revoke_candidates else "") + "...",
                        "current_step": f"Đang đồng bộ {dev_name} ({dev_idx}/{total_dev_count} thiết bị)...",
                    })

                    # Step 2: Apply desired users (Smart Delta when only_changes=True)
                    desired_items = sorted(desired_by_emp.items(), key=lambda kv: kv[0])
                    changes_done_on_dev = 0
                    for idx_u, (emp_no, entry) in enumerate(desired_items, start=1):
                        if cancel_event is not None and cancel_event.is_set():
                            cancelled_here = True
                            break
                        snap = entry["snap"]
                        pid = entry["person_id"]
                        desired_doors = entry["doors"]
                        desired_plans = entry["plans"]
                        default_plan = entry["default_plan"]
                        person_pending = entry["sync_status"] == "pending"

                        existing = existing_map.get(emp_no) if existing_map is not None else None
                        if only_changes and existing is not None:
                            ex_doors, ex_plans = _parse_existing_user_rights(existing, max_doors=dev.door_count)
                            ex_name = str(existing.get("name") or "").strip()
                            ex_num_cards = existing.get("numOfCard")
                            ex_num_fp = existing.get("numOfFP")
                            cards_missing = (ex_num_cards is not None and len(snap["cards"]) > int(ex_num_cards))
                            fps_missing = (ex_num_fp is not None and len(snap["fingerprints"]) > int(ex_num_fp))
                            rights_match = (
                                ex_doors == desired_doors
                                and all(str(ex_plans.get(d, "1")) == str(desired_plans.get(d, "1")) for d in desired_doors)
                            )
                            profile_match = (
                                ex_name == (snap["full_name"] or emp_no)
                                and _validity_matches(snap, existing)
                            )

                            # Case 1: Unchanged -> SKIP with 0 HTTP requests!
                            if rights_match and profile_match and not person_pending and not cards_missing and not fps_missing:
                                unchanged_skipped += 1
                                processed += 1
                                emp_outcomes[emp_no] = True
                                if processed % 25 == 0 or processed == total_for_dev:
                                    _emit({
                                        "type": "device_update",
                                        "device_id": dev_id, "device_name": dev_name, "status": "applying",
                                        "processed_users": processed, "updated": updated,
                                        "unchanged_skipped": unchanged_skipped, "revoked": revoked, "failed": failed,
                                    })
                                continue

                            # Case 2: Door-right / profile only update -> 1 UserInfo/Modify call (no FP/card/face re-upload)
                            if not person_pending and not cards_missing and not fps_missing:
                                changes_done_on_dev += 1
                                _emit({
                                    "type": "device_update",
                                    "device_id": dev_id, "device_name": dev_name, "status": "applying",
                                    "current_step": f"Đang cập nhật quyền cửa {dev_name}: {emp_no} {snap['full_name']} ({changes_done_on_dev} thay đổi)...",
                                })
                                u_ok = False
                                u_err = ""
                                try:
                                    u_ok = await adapter.update_person(
                                        emp_no, snap["full_name"],
                                        validity_start=snap["v_start"], validity_end=snap["v_end"],
                                        door_rights=desired_doors, right_plan=desired_plans, plan_template_no=default_plan,
                                        pin=snap["pin"], gender=snap["gender"],
                                    )
                                except Exception as e:
                                    u_ok = False
                                    u_err = str(e)

                                fp_fail = 0
                                fp_fail_msgs: list[str] = []
                                # On multi-door controller, if new doors were added, push FP ONLY to newly added doors' readers
                                if u_ok and dev.door_count > 1 and snap["fingerprints"] and hasattr(adapter, "push_user_fingerprint"):
                                    added_doors = sorted(set(desired_doors) - set(ex_doors))
                                    if added_doors:
                                        added_readers = sorted({r for d in added_doors for r in (2 * d - 1, 2 * d)})
                                        for fno, ftype, tdata in snap["fingerprints"]:
                                            try:
                                                fp_res = await adapter.push_user_fingerprint(
                                                    emp_no, fno, tdata,
                                                    card_reader_nos=added_readers,
                                                    finger_type=ftype or "normalFP",
                                                )
                                            except Exception as e:
                                                fp_res = {"ok": False, "skipped": False, "message": str(e)}
                                            if not fp_res.get("ok") and not fp_res.get("skipped"):
                                                fp_fail += 1
                                                fmsg = fp_res.get("message") or "failed"
                                                fp_fail_msgs.append(fmsg)
                                                pending_logs.append((pid, emp_no, "apply_group_fingerprint", "failed", fmsg))
                                                _record_error(emp_no, snap["full_name"], _sync_action_label("apply_group_fingerprint"), fmsg)

                                if u_ok and fp_fail == 0:
                                    updated += 1
                                    emp_outcomes[emp_no] = True
                                    pending_logs.append((
                                        pid, emp_no, "apply_group_user", "success",
                                        f"delta doorRight {','.join(map(str, ex_doors))} -> {','.join(map(str, desired_doors))}",
                                    ))
                                else:
                                    failed += 1
                                    emp_outcomes[emp_no] = False
                                    if not u_ok:
                                        ad_err = getattr(adapter, "last_error", None)
                                        err_reason = u_err or ad_err or f"delta update failed (doors {','.join(map(str, desired_doors))})"
                                        pending_logs.append((pid, emp_no, "apply_group_user", "failed", err_reason))
                                        _record_error(emp_no, snap["full_name"], _sync_action_label("apply_group_user"), err_reason)
                                processed += 1
                                _emit({
                                    "type": "device_update",
                                    "device_id": dev_id, "device_name": dev_name, "status": "applying",
                                    "processed_users": processed, "updated": updated,
                                    "unchanged_skipped": unchanged_skipped, "revoked": revoked, "failed": failed,
                                })
                                if getattr(adapter, "auth_failed", False):
                                    tripped_auth_error = True
                                    break
                                continue

                        # Case 3: New user, pending person, missing cards/FPs, Apply All, or no pre-scan map -> Full push
                        changes_done_on_dev += 1
                        _emit({
                            "type": "device_update",
                            "device_id": dev_id, "device_name": dev_name, "status": "applying",
                            "current_step": f"Đang đẩy đầy đủ {dev_name}: {emp_no} {snap['full_name']} ({idx_u}/{len(desired_items)})...",
                        })
                        is_new = (existing_map is not None and existing is None)
                        push_res = await _push_full_snapshot_with_adapter(
                            adapter, dev, snap,
                            door_rights=desired_doors, plan_map=desired_plans, default_plan=default_plan,
                            is_new_user=is_new, action="apply_group",
                        )
                        for lact, lst, lmsg in push_res["logs"]:
                            pending_logs.append((pid, emp_no, lact, lst, lmsg))
                            if lst == "failed":
                                _record_error(emp_no, snap["full_name"], _sync_action_label(lact), lmsg)
                        if push_res["ok"]:
                            updated += 1
                            emp_outcomes[emp_no] = True
                        else:
                            failed += 1
                            emp_outcomes[emp_no] = False
                        processed += 1
                        _emit({
                            "type": "device_update",
                            "device_id": dev_id, "device_name": dev_name, "status": "applying",
                            "processed_users": processed, "updated": updated,
                            "unchanged_skipped": unchanged_skipped, "revoked": revoked, "failed": failed,
                        })
                        if getattr(adapter, "auth_failed", False):
                            tripped_auth_error = True
                            break

                    # Step 3: Revoke removed DB-managed members on this device
                    if not cancelled_here and not tripped_auth_error:
                        for ex_emp, ex_user, remaining_doors, ex_plans, other_snap in revoke_candidates:
                            if cancel_event is not None and cancel_event.is_set():
                                cancelled_here = True
                                break
                            rev_pid = db_emp_to_pid.get(ex_emp)
                            ex_name = (
                                (other_snap["full_name"] if other_snap else "")
                                or str(ex_user.get("name") or ex_emp)
                            ).strip()
                            _emit({
                                "type": "device_update",
                                "device_id": dev_id, "device_name": dev_name, "status": "applying",
                                "current_step": f"Đang thu hồi quyền cửa trên {dev_name}: {ex_emp} {ex_name}...",
                            })
                            rev_ok = False
                            rev_msg = ""
                            try:
                                if remaining_doors:
                                    rem_plans = {d: ex_plans.get(d, "1") for d in remaining_doors}
                                    upd_kwargs: dict[str, Any] = {
                                        "door_rights": remaining_doors,
                                        "right_plan": rem_plans,
                                        "plan_template_no": next(iter(rem_plans.values()), "1"),
                                    }
                                    if other_snap:
                                        upd_kwargs.update({
                                            "validity_start": other_snap["v_start"],
                                            "validity_end": other_snap["v_end"],
                                            "pin": other_snap["pin"],
                                            "gender": other_snap["gender"],
                                        })
                                    rev_ok = await adapter.update_person(ex_emp, ex_name, **upd_kwargs)
                                    rev_msg = f"thu hồi cửa -> còn cửa {','.join(map(str, remaining_doors))}"
                                else:
                                    if hasattr(adapter, "delete_person"):
                                        rev_ok = bool(await adapter.delete_person(ex_emp))
                                    rev_msg = "thu hồi toàn bộ quyền trên thiết bị (đã xóa user khỏi bộ AC)"
                                if not rev_ok:
                                    ad_err = getattr(adapter, "last_error", None)
                                    if ad_err and ad_err not in rev_msg:
                                        rev_msg = f"{rev_msg} — {ad_err}"
                            except Exception as e:
                                rev_ok = False
                                rev_msg = f"lỗi thu hồi: {e}"

                            if rev_ok:
                                revoked += 1
                                pending_logs.append((rev_pid, ex_emp, "apply_group_revoke", "success", rev_msg))
                            else:
                                failed += 1
                                pending_logs.append((rev_pid, ex_emp, "apply_group_revoke", "failed", rev_msg))
                                _record_error(ex_emp, ex_name, _sync_action_label("apply_group_revoke"), rev_msg)
                            processed += 1
                            _emit({
                                "type": "device_update",
                                "device_id": dev_id, "device_name": dev_name, "status": "applying",
                                "processed_users": processed, "updated": updated,
                                "unchanged_skipped": unchanged_skipped, "revoked": revoked, "failed": failed,
                            })
                            if getattr(adapter, "auth_failed", False):
                                tripped_auth_error = True
                                break

                    elapsed_ms = int((time.perf_counter() - t0) * 1000)
                    unprocessed = max(0, total_for_dev - processed)
                    if cancelled_here:
                        final_status = "cancelled"
                    elif tripped_auth_error or (failed > 0 and (updated + unchanged_skipped + revoked) == 0):
                        final_status = "failed"
                    else:
                        final_status = "done"

                    if cancelled_here:
                        dev_message = f"Đã dừng ({updated} cập nhật, {unchanged_skipped} bỏ qua, {revoked} thu hồi" + (f", {unprocessed} chưa chạy hết" if unprocessed else "") + ")"
                    else:
                        parts = []
                        if updated:
                            parts.append(f"{updated} cập nhật")
                        if unchanged_skipped:
                            parts.append(f"{unchanged_skipped} đã khớp")
                        if revoked:
                            parts.append(f"{revoked} thu hồi")
                        if failed:
                            parts.append(f"{failed} lỗi")
                        if unprocessed:
                            parts.append(f"{unprocessed} chưa chạy hết")
                        if tripped_auth_error:
                            parts.append("dừng do HTTP 401")
                        dev_message = ", ".join(parts) if parts else "Không có thay đổi"

                    _emit({
                        "type": "device_update",
                        "device_id": dev_id, "device_name": dev_name, "status": final_status,
                        "total_users": total_for_dev, "processed_users": processed,
                        "updated": updated, "unchanged_skipped": unchanged_skipped,
                        "revoked": revoked, "failed": failed,
                        "elapsed_ms": elapsed_ms, "message": dev_message,
                        "log_level": "danger" if tripped_auth_error else ("warning" if (failed > 0 or cancelled_here or unprocessed > 0) else "success"),
                        "log_text": f"{dev_name}: {dev_message} ({elapsed_ms}ms)",
                    })

                    return {
                        "device": dev,
                        "device_id": dev_id,
                        "device_name": dev_name,
                        "doors": sorted(target_door_set),
                        "updated": updated,
                        "unchanged_skipped": unchanged_skipped,
                        "revoked": revoked,
                        "failed": failed,
                        "unprocessed": unprocessed,
                        "ok_count": updated + unchanged_skipped,
                        "elapsed_ms": elapsed_ms,
                        "emp_outcomes": emp_outcomes,
                        "logs": pending_logs,
                        "error_details": dev_error_details,
                        "tripped_auth_error": tripped_auth_error,
                        "cancelled": cancelled_here,
                        "message": dev_message,
                    }
                finally:
                    _ACTIVE_APPLY_DEVICE_IDS.discard(dev_id)

    device_raw_results = await asyncio.gather(
        *(_run_one_device(idx, dp) for idx, dp in enumerate(device_plans, start=1))
    )

    # 3. Persist logs, device auth_error flags, person sync_status, and per-group sync status
    dev_res_by_id: dict[int, dict[str, Any]] = {}
    any_cancelled = False
    total_updated = 0
    total_unchanged_skipped = 0
    total_revoked = 0
    total_failed_ops = 0
    total_aborted_ops = 0
    all_error_details: list[dict[str, Any]] = []

    person_dev_ok: dict[int, bool] = {}
    person_dev_names: dict[int, list[str]] = {}

    for dr in device_raw_results:
        dev: Device = dr["device"]
        dev_res_by_id[dev.id] = dr
        if dr["cancelled"]:
            any_cancelled = True
        if dr["tripped_auth_error"]:
            device_service.mark_device_auth_error(dev)
            db.add(dev)
        total_updated += dr["updated"]
        total_unchanged_skipped += dr["unchanged_skipped"]
        total_revoked += dr["revoked"]
        total_failed_ops += dr["failed"]
        total_aborted_ops += int(dr.get("unprocessed") or 0)
        for err_item in dr.get("error_details") or []:
            if len(all_error_details) < MAX_APPLY_ERROR_DETAILS:
                all_error_details.append(err_item)

        for pid, emp_no, lact, lst, lmsg in dr["logs"]:
            db.add(PersonSyncLog(
                device_id=dev.id,
                device_name=dev.name[:120],
                person_id=pid,
                employee_no=emp_no,
                action=lact,
                status=lst,
                message=(lmsg or "")[:2000],
            ))
        for emp_no, ok_flag in dr["emp_outcomes"].items():
            pid = db_emp_to_pid.get(emp_no)
            if pid is None:
                continue
            prev = person_dev_ok.get(pid, True)
            person_dev_ok[pid] = prev and ok_flag
            person_dev_names.setdefault(pid, []).append(dev.name)

    for pid, all_ok in person_dev_ok.items():
        p = persons_by_id.get(pid)
        if p is None:
            continue
        p.sync_status = "synced" if all_ok else "partial"
        p.sync_message = f"Đã đồng bộ tới {', '.join(person_dev_names.get(pid, [])[:4])}"

    now = datetime.now(timezone.utc)
    group_results: list[dict[str, Any]] = []
    for g in target_groups:
        g_devs = group_doors_map.get(g.id, {})
        g_member_ids = group_member_pids.get(g.id, set())
        g_member_emps = [pid_to_emp[pid] for pid in g_member_ids if pid in pid_to_emp]

        if not g_devs:
            group_results.append({
                "group_id": g.id, "group_name": g.name, "status": "no_doors", "ok": False,
                "message": "Nhóm chưa có cửa thiết bị nào", "devices": [],
                "members": len(g_member_emps), "ok_count": 0, "failed": 0, "aborted": 0,
            })
            continue

        g_per_dev: list[dict[str, Any]] = []
        g_ok = 0
        g_fail = 0
        g_aborted = 0
        g_rev = 0
        g_skip = 0
        g_upd = 0
        g_cancelled = False

        for did, dnos in sorted(g_devs.items()):
            dr = dev_res_by_id.get(did)
            if dr is None:
                g_fail += max(1, len(g_member_emps))
                continue
            if dr["cancelled"]:
                g_cancelled = True
            d_ok = 0
            d_fail = 0
            d_aborted = 0
            for eno in g_member_emps:
                outcome = dr["emp_outcomes"].get(eno)
                if outcome is True:
                    d_ok += 1
                elif outcome is False:
                    d_fail += 1
                else:
                    # Member was never processed (device stopped early / aborted / cancelled)
                    d_aborted += 1
            if not g_member_emps and dr["failed"] > 0:
                d_fail += dr["failed"]
            g_ok += d_ok
            g_fail += d_fail
            g_aborted += d_aborted
            g_rev += dr["revoked"]
            g_skip += dr["unchanged_skipped"]
            g_upd += dr["updated"]
            g_per_dev.append({
                "device_id": did,
                "device_name": dr["device_name"],
                "doors": sorted(dnos),
                "ok": d_ok,
                "failed": d_fail,
                "aborted": d_aborted,
                "updated": dr["updated"],
                "unchanged_skipped": dr["unchanged_skipped"],
                "revoked": dr["revoked"],
            })

        if not g_member_emps and g_rev == 0 and g_fail == 0 and g_aborted == 0:
            group_results.append({
                "group_id": g.id, "group_name": g.name, "status": "no_members", "ok": False,
                "message": "Nhóm chưa có thành viên", "devices": g_per_dev,
                "members": 0, "ok_count": 0, "failed": 0, "aborted": 0,
            })
            continue

        g_not_ok = g_fail + g_aborted
        g_total = g_ok + g_not_ok
        if g_cancelled:
            status_str = "cancelled"
            if g_not_ok > 0:
                g.sync_status = (
                    SYNC_STATUS_PARTIALLY_APPLIED
                    if (g_ok > 0 or g_rev > 0)
                    else (SYNC_STATUS_APPLY_FAILED if g_fail > 0 else SYNC_STATUS_TO_BE_APPLIED)
                )
            reason_bits = []
            if g_fail:
                reason_bits.append(f"{g_fail} lỗi")
            if g_aborted:
                reason_bits.append(f"{g_aborted} chưa chạy hết")
            reason_suffix = f", {' / '.join(reason_bits)}" if reason_bits else ""
            message = f"Đã dừng giữa chừng ({g_ok}/{g_total} thành công{reason_suffix})"
        elif g_not_ok == 0:
            status_str = "success"
            g.sync_status = SYNC_STATUS_ALL_APPLIED
            detail_bits = []
            if g_upd:
                detail_bits.append(f"{g_upd} cập nhật")
            if g_skip:
                detail_bits.append(f"{g_skip} đã khớp sẵn")
            if g_rev:
                detail_bits.append(f"{g_rev} thu hồi")
            suffix = f" ({', '.join(detail_bits)})" if detail_bits else ""
            message = f"Đã áp dụng tới {len(g_per_dev)} thiết bị cho {len(g_member_emps)} người{suffix}"
        elif g_ok > 0 or g_rev > 0:
            status_str = "partial"
            g.sync_status = SYNC_STATUS_PARTIALLY_APPLIED
            reason_bits = []
            if g_fail:
                reason_bits.append(f"{g_fail} lỗi")
            if g_aborted:
                reason_bits.append(f"{g_aborted} chưa chạy hết")
            message = f"Hoàn tất một phần: {g_ok}/{g_total} thành công ({' / '.join(reason_bits)})"
        else:
            status_str = "failed"
            g.sync_status = SYNC_STATUS_APPLY_FAILED
            reason_bits = []
            if g_fail:
                reason_bits.append(f"{g_fail} lỗi")
            if g_aborted:
                reason_bits.append(f"{g_aborted} chưa chạy hết")
            message = f"Áp dụng thất bại ({' / '.join(reason_bits)})"

        g.last_applied_at = now
        g.last_apply_status = status_str
        g.last_apply_message = message

        for d in g_per_dev:
            d_not_ok = d["failed"] + d["aborted"]
            dev_status = "SUCCESS" if d_not_ok == 0 else ("PARTIAL" if d["ok"] > 0 else "FAILED")
            doors_lbl = ",".join(f"C{x}" for x in d["doors"])
            ab_suffix = f" · {d['aborted']} chưa chạy hết" if d["aborted"] else ""
            db.add(PersonSyncLog(
                device_id=d["device_id"],
                device_name=d["device_name"][:120],
                person_id=None,
                employee_no=None,
                action="apply_group_device",
                status=dev_status,
                message=f"{g.name}: {d['ok']}/{d['ok'] + d_not_ok} thành công ({doors_lbl}){ab_suffix}",
            ))
        db.add(PersonSyncLog(
            device_id=None,
            device_name=", ".join(d["device_name"] for d in g_per_dev)[:120],
            person_id=None,
            employee_no=None,
            action="apply_group",
            status=status_str.upper(),
            message=f"{g.name}: {message}",
        ))
        group_results.append({
            "group_id": g.id,
            "group_name": g.name,
            "status": status_str,
            "sync_status": g.sync_status,
            "sync_status_label": sync_status_label(g.sync_status),
            "ok": g_not_ok == 0 and not g_cancelled,
            "message": message,
            "devices": g_per_dev,
            "members": len(g_member_emps),
            "ok_count": g_ok,
            "failed": g_fail,
            "aborted": g_aborted,
            "updated_count": g_upd,
            "unchanged_skipped_count": g_skip,
            "revoked_count": g_rev,
        })

    await db.flush()
    return {
        "group_results": group_results,
        "device_results": [
            {
                "device_id": dr["device_id"],
                "device_name": dr["device_name"],
                "doors": dr["doors"],
                "updated": dr["updated"],
                "unchanged_skipped": dr["unchanged_skipped"],
                "revoked": dr["revoked"],
                "failed": dr["failed"],
                "unprocessed": int(dr.get("unprocessed") or 0),
                "elapsed_ms": dr.get("elapsed_ms", 0),
                "message": dr.get("message", ""),
            }
            for dr in device_raw_results
        ],
        "updated_count": total_updated,
        "unchanged_skipped_count": total_unchanged_skipped,
        "revoked_count": total_revoked,
        "failed_count": total_failed_ops,
        "aborted_count": total_aborted_ops,
        "error_details": all_error_details,
        "cancelled": any_cancelled,
    }


async def apply_group(db: AsyncSession, group_id: int, actor: str = "",
                      device_ids: list[int] | None = None,
                      only_changes: bool = True) -> dict | None:
    group = await db.get(AccessGroup, group_id)
    if group is None:
        return None
    plan_res = await _execute_device_centric_apply(
        db,
        [group],
        only_changes=only_changes,
        device_ids=device_ids,
        actor=actor,
        scoped_group_selection=True,
        requested_group_ids=[group.id],
    )
    if not plan_res["group_results"]:
        return {
            "group_id": group.id, "group_name": group.name, "status": "no_doors", "ok": False,
            "message": "Nhóm chưa có cửa thiết bị nào", "devices": [],
            "members": 0, "ok_count": 0, "failed": 0, "aborted": 0,
        }
    return plan_res["group_results"][0]


async def apply_groups_bulk(
    db: AsyncSession,
    group_ids: list[int] | None = None,
    only_changes: bool = False,
    actor: str = "",
    device_ids: list[int] | None = None,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
    cancel_event: asyncio.Event | None = None,
) -> dict:
    """Apply multiple Access Groups using Device-centric Smart Delta Apply.

    - When `only_changes=True` (Apply Changes to Device), skips groups already in `all_applied`
      state and uses Smart Delta diff per device to skip unchanged users & send minimal requests.
    - When `only_changes=False` (Apply All to Device), pushes all selected/active groups using
      device-centric deduplication (each person processed once per device with union of door rights).
    """
    q = select(AccessGroup).order_by(AccessGroup.id)
    clean_ids: list[int] | None = None
    if group_ids:
        clean_ids = sorted({int(i) for i in group_ids if str(i).strip().isdigit()})
        q = q.where(AccessGroup.id.in_(clean_ids))
    else:
        q = q.where(AccessGroup.is_active.is_(True))
    groups = list((await db.execute(q)).scalars().all())
    groups.sort(key=_group_sort_key)

    targets: list[AccessGroup] = []
    skipped_all_applied = 0
    for g in groups:
        st = resolve_sync_status(g)
        if only_changes and st == SYNC_STATUS_ALL_APPLIED:
            skipped_all_applied += 1
            continue
        targets.append(g)

    if not targets:
        msg = (
            f"Tất cả {skipped_all_applied} nhóm đều đã ở trạng thái All applied, không có thay đổi cần đẩy."
            if only_changes and skipped_all_applied > 0
            else "Không có nhóm truy cập nào để áp dụng."
        )
        if progress_cb is not None:
            progress_cb({
                "type": "plan_ready",
                "total_groups": 0,
                "skipped_all_applied": skipped_all_applied,
                "total_devices": 0,
                "total_operations": 0,
                "devices": [],
                "current_step": msg,
            })
        return {
            "ok": True,
            "only_changes": only_changes,
            "total_candidates": 0,
            "skipped_all_applied": skipped_all_applied,
            "applied_ok": 0,
            "applied_partial": 0,
            "applied_failed": 0,
            "skipped_empty": 0,
            "updated_count": 0,
            "unchanged_skipped_count": 0,
            "revoked_count": 0,
            "failed_count": 0,
            "aborted_count": 0,
            "error_details": [],
            "cancelled": False,
            "message": msg,
            "results": [],
            "devices": [],
        }

    plan_res = await _execute_device_centric_apply(
        db,
        targets,
        only_changes=only_changes,
        device_ids=device_ids,
        actor=actor,
        progress_cb=progress_cb,
        cancel_event=cancel_event,
        scoped_group_selection=bool(clean_ids),
        requested_group_ids=clean_ids,
    )
    results = plan_res["group_results"]
    applied_ok = 0
    applied_partial = 0
    applied_failed = 0
    skipped_empty = 0
    for res in results:
        st = res.get("status")
        if st == "success":
            applied_ok += 1
        elif st == "partial":
            applied_partial += 1
        elif st in ("no_doors", "no_members"):
            skipped_empty += 1
        elif st == "cancelled":
            pass
        else:
            applied_failed += 1

    cancelled = bool(plan_res.get("cancelled"))
    aborted_count = int(plan_res.get("aborted_count") or 0)
    ok_overall = (
        (not cancelled)
        and applied_failed == 0
        and applied_partial == 0
        and plan_res["failed_count"] == 0
        and aborted_count == 0
    )
    mode_lbl = "Apply Changes (Smart Delta)" if only_changes else "Apply All"
    if not ok_overall and not cancelled and (applied_partial > 0 or applied_ok > 0 or plan_res["updated_count"] > 0):
        err_bits = []
        if plan_res["failed_count"]:
            err_bits.append(f"{plan_res['failed_count']} lỗi")
        if aborted_count:
            err_bits.append(f"{aborted_count} chưa chạy hết")
        err_summary = " / ".join(err_bits) if err_bits else f"{applied_partial} một phần"
        parts = [f"{mode_lbl}: Hoàn tất một phần ({err_summary}) — {applied_ok}/{len(targets)} nhóm hoàn tất"]
    else:
        parts = [f"{mode_lbl}: {applied_ok}/{len(targets)} nhóm thành công"]
    if plan_res["updated_count"]:
        parts.append(f"{plan_res['updated_count']} cập nhật")
    if plan_res["unchanged_skipped_count"]:
        parts.append(f"{plan_res['unchanged_skipped_count']} đã khớp (bỏ qua nhanh)")
    if plan_res["revoked_count"]:
        parts.append(f"{plan_res['revoked_count']} thu hồi")
    if applied_partial:
        parts.append(f"{applied_partial} nhóm một phần")
    if applied_failed:
        parts.append(f"{applied_failed} nhóm lỗi")
    if aborted_count and ok_overall is False and cancelled:
        parts.append(f"{aborted_count} chưa chạy hết")
    if skipped_empty:
        parts.append(f"{skipped_empty} nhóm trống")
    if skipped_all_applied:
        parts.append(f"bỏ qua {skipped_all_applied} nhóm All applied")
    if cancelled:
        parts.append("đã dừng theo yêu cầu")
    return {
        "ok": ok_overall,
        "only_changes": only_changes,
        "total_candidates": len(targets),
        "skipped_all_applied": skipped_all_applied,
        "applied_ok": applied_ok,
        "applied_partial": applied_partial,
        "applied_failed": applied_failed,
        "skipped_empty": skipped_empty,
        "updated_count": plan_res["updated_count"],
        "unchanged_skipped_count": plan_res["unchanged_skipped_count"],
        "revoked_count": plan_res["revoked_count"],
        "failed_count": plan_res["failed_count"],
        "aborted_count": aborted_count,
        "error_details": plan_res.get("error_details") or [],
        "cancelled": cancelled,
        "message": " · ".join(parts),
        "results": results,
        "devices": plan_res["device_results"],
    }


async def get_applying_status(db: AsyncSession, limit: int = 100) -> dict:
    """Return current Access Group sync summary, Apply history, and recent per-person failures."""
    rows = await list_groups(db)
    summary = {
        "total": len(rows),
        "all_applied": 0,
        "to_be_applied": 0,
        "apply_failed": 0,
        "partially_applied": 0,
    }
    group_items = []
    for r in rows:
        g = r["group"]
        st = r["sync_status"]
        if st in summary:
            summary[st] += 1
        group_items.append({
            "id": g.id,
            "name": g.name,
            "sync_status": st,
            "sync_status_label": r["sync_status_label"],
            "member_count": r["member_count"],
            "door_count": r["door_count"],
            "last_applied_at": g.last_applied_at.isoformat() if g.last_applied_at else None,
            "last_apply_status": g.last_apply_status,
            "last_apply_message": g.last_apply_message,
        })

    cap = max(1, min(int(limit or 100), 300))
    log_rows = list((await db.execute(
        select(PersonSyncLog)
        .where(PersonSyncLog.action.in_(("apply_group", "apply_group_device")))
        .order_by(PersonSyncLog.id.desc())
        .limit(cap)
    )).scalars().all())

    logs = []
    for log in log_rows:
        msg = log.message or ""
        group_name = ""
        detail = msg
        if ":" in msg:
            left, right = msg.split(":", 1)
            group_name = left.strip()
            detail = right.strip()
        logs.append({
            "id": log.id,
            "action": log.action,
            "group_name": group_name or "--",
            "device_id": log.device_id,
            "device_name": log.device_name or "--",
            "status": log.status,
            "message": detail,
            "created_at": log.created_at.isoformat() if log.created_at else None,
        })

    # Per-person failed sync logs joined with Person for full_name visibility
    fail_rows = list((await db.execute(
        select(PersonSyncLog, Person.full_name)
        .outerjoin(Person, Person.id == PersonSyncLog.person_id)
        .where(
            func.lower(PersonSyncLog.status) == "failed",
            PersonSyncLog.action.notin_(("apply_group", "apply_group_device")),
        )
        .order_by(PersonSyncLog.id.desc())
        .limit(cap)
    )).all())

    missing_name_emps = sorted({
        str(log.employee_no).strip()
        for log, fname in fail_rows
        if not fname and log.employee_no
    })
    emp_name_fallback: dict[str, str] = {}
    if missing_name_emps:
        for eno, fname in (await db.execute(
            select(Person.employee_no, Person.full_name).where(Person.employee_no.in_(missing_name_emps))
        )).all():
            if eno and fname:
                emp_name_fallback[str(eno).strip()] = fname

    recent_failures = []
    for log, fname in fail_rows:
        eno = (log.employee_no or "").strip()
        resolved_name = fname or emp_name_fallback.get(eno) or "--"
        recent_failures.append({
            "id": log.id,
            "device_id": log.device_id,
            "device_name": log.device_name or "--",
            "employee_no": eno or "--",
            "full_name": resolved_name,
            "action": log.action,
            "step": _sync_action_label(log.action),
            "status": log.status,
            "message": log.message or "",
            "created_at": log.created_at.isoformat() if log.created_at else None,
        })

    return {
        "summary": summary,
        "groups": group_items,
        "logs": logs,
        "recent_failures": recent_failures,
    }


def resolve_door_refs_for_devices(
    devices: list[Device],
    door_refs: list[dict[str, str]],
) -> tuple[list[tuple[int, int]], list[dict[str, str]]]:
    """Resolve [{'code': ..., 'room_no': ...}] references to exact (device_id, door_no) pairs.

    Supports flexible leading-zero matching (R.COR.8 <-> R.COR.08), floorless variants
    (R.MF1.10 <-> R.MF1.F1.10), and disambiguating duplicate codes (R.HOR.08) via room_no.
    """
    from app.services.factory_catalog import _code_aliases, _normalize_code, parse_door_labels

    by_code_room: dict[tuple[str, str], list[tuple[int, int]]] = {}
    by_alias_room: dict[tuple[str, str], list[tuple[int, int]]] = {}
    by_exact_code: dict[str, list[tuple[int, int, str, str]]] = {}
    by_code: dict[str, list[tuple[int, int, str, str]]] = {}
    by_alias: dict[str, list[tuple[int, int, str, str]]] = {}
    by_room: dict[str, list[tuple[int, int]]] = {}

    for dev in devices:
        labels = parse_door_labels(getattr(dev, "door_labels", None))
        max_ch = dev.door_count if dev.door_count > 0 else 1
        for ch_str, entry in labels.items():
            try:
                dno = int(ch_str)
            except (TypeError, ValueError):
                continue
            if dno < 1 or dno > max_ch:
                continue
            raw_code = (entry.get("code") or "").strip()
            room_no = (entry.get("room_no") or "").strip()
            if not raw_code and not room_no:
                continue
            norm = _normalize_code(raw_code)
            aliases = _code_aliases(raw_code)
            pair = (dev.id, dno)
            if room_no:
                by_room.setdefault(room_no, []).append(pair)
                if norm:
                    by_code_room.setdefault((norm, room_no), []).append(pair)
                for al in aliases:
                    by_alias_room.setdefault((al, room_no), []).append(pair)
            if raw_code:
                by_exact_code.setdefault(raw_code.upper(), []).append((dev.id, dno, raw_code, room_no))
            if norm:
                by_code.setdefault(norm, []).append((dev.id, dno, raw_code, room_no))
            for al in aliases:
                by_alias.setdefault(al, []).append((dev.id, dno, raw_code, room_no))

    resolved: set[tuple[int, int]] = set()
    unmapped: list[dict[str, str]] = []

    for ref in door_refs or []:
        raw_code = str(ref.get("code") or "").strip()
        room_no = str(ref.get("room_no") or "").strip()
        norm = _normalize_code(raw_code)
        aliases = _code_aliases(raw_code)
        hits: list[tuple[int, int]] = []

        # Priority 1: explicit (normalized_code, room_no) or unique room_no match
        # Guarantees R.COR.8 (00111070) and R.COR.08 (0111058) never collide.
        if room_no and norm and (norm, room_no) in by_code_room:
            hits = by_code_room[(norm, room_no)]
        elif room_no:
            for al in aliases:
                if (al, room_no) in by_alias_room:
                    hits = by_alias_room[(al, room_no)]
                    break
        if not hits and room_no and len(by_room.get(room_no) or []) == 1:
            hits = by_room[room_no]

        # Priority 2: exact raw code match (distinguishes bare R.COR.8 vs R.COR.08)
        if not hits and raw_code and raw_code.upper() in by_exact_code:
            cands = by_exact_code[raw_code.upper()]
            if room_no:
                filtered = [(d, n) for d, n, _, r in cands if r == room_no]
                hits = filtered or [(d, n) for d, n, _, _ in cands]
            elif len(cands) == 1:
                hits = [(cands[0][0], cands[0][1])]

        # Priority 3: normalized code match (leading-zero tolerant)
        if not hits and norm and norm in by_code:
            cands = by_code[norm]
            if room_no:
                filtered = [(d, n) for d, n, _, r in cands if r == room_no]
                hits = filtered or [(d, n) for d, n, _, _ in cands]
            elif len(cands) == 1:
                hits = [(cands[0][0], cands[0][1])]
            else:
                plain = [(d, n) for d, n, rc, _ in cands if "(" not in rc]
                hits = plain if len(plain) == 1 else [(d, n) for d, n, _, _ in cands]

        # Priority 4: floorless alias (e.g. R.MF1.10 <-> R.MF1.F1.10)
        if not hits:
            for al in aliases:
                cands = by_alias.get(al) or []
                if not cands:
                    continue
                if room_no:
                    filtered = [(d, n) for d, n, _, r in cands if r == room_no]
                    if filtered:
                        hits = filtered
                        break
                elif len(cands) == 1:
                    hits = [(cands[0][0], cands[0][1])]
                    break

        if hits:
            resolved.update(hits)
        else:
            unmapped.append({"code": raw_code, "room_no": room_no})

    return sorted(resolved), unmapped


async def replace_access_groups_from_specs(
    db: AsyncSession,
    specs: list[dict],
) -> dict:
    """Wipe all existing Access Groups (and door/member links) and import the given specs cleanly."""
    await db.execute(delete(AccessGroupDoor))
    await db.execute(delete(AccessGroupMember))
    for legacy_table in ("access_group_persons", "access_group_folders"):
        try:
            exists = (await db.execute(
                text("SELECT name FROM sqlite_master WHERE type='table' AND name=:t"),
                {"t": legacy_table},
            )).scalar_one_or_none()
            if exists:
                await db.execute(text(f'DELETE FROM "{legacy_table}"'))
        except Exception:
            pass
    await db.execute(delete(AccessGroup))
    await db.flush()

    devices = list((await db.execute(select(Device).where(Device.is_active.is_(True)))).scalars().all())
    by_host = {d.host: d for d in devices}

    created = 0
    total_doors = 0
    all_unmapped: list[dict] = []
    group_summaries: list[dict] = []

    for spec in specs:
        gname = str(spec["name"]).strip()[:128]
        desc = spec.get("description")
        is_active = bool(spec.get("is_active", True))
        door_refs = list(spec.get("door_refs") or [])
        if not door_refs and spec.get("door_codes"):
            door_refs = [{"code": c, "room_no": ""} for c in spec["door_codes"]]

        resolved, unmapped = resolve_door_refs_for_devices(devices, door_refs)
        doors_set = set(resolved)
        for host, dno in spec.get("device_doors") or []:
            dev = by_host.get(host)
            if dev is not None:
                doors_set.add((dev.id, int(dno)))
        sorted_doors = sorted(doors_set)

        for um in unmapped:
            all_unmapped.append({"group": gname, **um})

        grp = AccessGroup(
            name=gname,
            description=desc,
            is_active=is_active,
            plan_template_no=str(spec.get("plan_template_no") or "1").strip() or "1",
        )
        db.add(grp)
        await db.flush()
        for did, dno in sorted_doors:
            db.add(AccessGroupDoor(access_group_id=grp.id, device_id=did, door_no=dno))
        created += 1
        total_doors += len(sorted_doors)
        group_summaries.append({
            "id": grp.id,
            "stt": spec.get("stt"),
            "name": gname,
            "door_count": len(sorted_doors),
        })

    await db.flush()
    logger.info(
        "Replaced Access Groups: created=%d total_doors=%d unmapped=%d",
        created, total_doors, len(all_unmapped),
    )
    return {
        "created": created,
        "total": len(specs),
        "total_doors": total_doors,
        "unmapped": all_unmapped,
        "groups": group_summaries,
    }


async def seed_standard_access_groups(db: AsyncSession, only_if_empty: bool = True) -> dict:
    """Seed the 54 canonical factory Access Groups from factory_catalog.STANDARD_ACCESS_GROUPS.

    When `only_if_empty=True` (default on server startup), skips seeding if `access_groups`
    already contains any rows so admin edits or imported groups are never polluted on restart.
    """
    from app.services.factory_catalog import STANDARD_ACCESS_GROUPS

    existing_count = (await db.execute(select(func.count(AccessGroup.id)))).scalar() or 0
    if only_if_empty and existing_count > 0:
        return {
            "created": 0,
            "updated": 0,
            "skipped_non_empty": True,
            "existing": existing_count,
            "total": len(STANDARD_ACCESS_GROUPS),
            "total_doors": 0,
            "unmapped": [],
            "groups": [],
        }

    if existing_count == 0:
        res = await replace_access_groups_from_specs(db, STANDARD_ACCESS_GROUPS)
        res["updated"] = 0
        res["skipped_non_empty"] = False
        return res

    # only_if_empty=False: idempotently ensure each standard group exists without touching other groups
    devices = list((await db.execute(select(Device).where(Device.is_active.is_(True)))).scalars().all())
    created = 0
    updated = 0
    total_doors = 0
    all_unmapped: list[dict] = []
    group_summaries: list[dict] = []

    for spec in STANDARD_ACCESS_GROUPS:
        gname = spec["name"]
        desc = spec.get("description")
        is_active = bool(spec.get("is_active", True))
        sorted_doors, unmapped = resolve_door_refs_for_devices(devices, spec.get("door_refs") or [])
        for um in unmapped:
            all_unmapped.append({"group": gname, **um})

        existing = (await db.execute(
            select(AccessGroup).where(AccessGroup.name == gname)
        )).scalar_one_or_none()
        if existing is None:
            grp = AccessGroup(
                name=gname,
                description=desc,
                is_active=is_active,
                plan_template_no="1",
            )
            db.add(grp)
            await db.flush()
            for did, dno in sorted_doors:
                db.add(AccessGroupDoor(access_group_id=grp.id, device_id=did, door_no=dno))
            created += 1
            gid = grp.id
        else:
            existing.description = desc or existing.description
            current_doors = set((await db.execute(
                select(AccessGroupDoor.device_id, AccessGroupDoor.door_no)
                .where(AccessGroupDoor.access_group_id == existing.id)
            )).all())
            if sorted_doors and current_doors != set(sorted_doors):
                await db.execute(delete(AccessGroupDoor).where(AccessGroupDoor.access_group_id == existing.id))
                for did, dno in sorted_doors:
                    db.add(AccessGroupDoor(access_group_id=existing.id, device_id=did, door_no=dno))
                updated += 1
            gid = existing.id
        total_doors += len(sorted_doors)
        group_summaries.append({"id": gid, "stt": spec.get("stt"), "name": gname, "door_count": len(sorted_doors)})

    await db.flush()
    if created or updated:
        logger.info("Standard Access Groups seeded: created=%d updated=%d", created, updated)
    return {
        "created": created,
        "updated": updated,
        "skipped_non_empty": False,
        "total": len(STANDARD_ACCESS_GROUPS),
        "total_doors": total_doors,
        "unmapped": all_unmapped,
        "groups": group_summaries,
    }


async def seed_area_access_groups(db: AsyncSession, only_if_empty: bool = True) -> dict:
    """Backwards-compatible alias for seed_standard_access_groups."""
    return await seed_standard_access_groups(db, only_if_empty=only_if_empty)


async def rescan_doors_and_reconcile_groups(
    db: AsyncSession,
    device_ids: list[int] | None = None,
) -> dict:
    """Read-only ISAPI scan of physical door names across active controllers and reconcile Access Group doors.

    1. Calls GET /ISAPI/AccessControl/Door/param/1..door_count on each active controller (NEVER writes to devices).
       Skips devices in status='auth_error' to respect the 401 circuit breaker.
    2. Saves each live `isapi_door_name` into `devices.door_labels` and reconciles canonical
       (code, name, room_no, area) when matched by `match_isapi_door_name(raw_name, device_host)`.
    3. Re-resolves (device_id, door_no) for all standard Access Groups currently in `access_groups`,
       preserving existing members and any custom groups.
    """
    import asyncio

    from app.services import device_service
    from app.services.factory_catalog import (
        STANDARD_ACCESS_GROUPS,
        dump_door_labels,
        match_isapi_door_name,
        parse_door_labels,
    )

    q = select(Device).where(Device.is_active.is_(True), Device.door_count > 0).order_by(Device.area_name, Device.name)
    if device_ids:
        q = q.where(Device.id.in_(device_ids))
    devices = list((await db.execute(q)).scalars().all())
    if not devices:
        return {
            "ok": False,
            "message": "Không có thiết bị điều khiển cửa nào để quét",
            "devices_scanned": 0,
            "devices_ok": 0,
            "doors_read": 0,
            "channels_matched_isapi": 0,
            "channels_updated": 0,
            "groups_reconciled": 0,
            "groups_updated": 0,
            "total_doors_linked": 0,
            "unmapped": [],
            "devices": [],
        }

    sem = asyncio.Semaphore(6)

    async def probe_one(dev: Device) -> dict:
        async with sem:
            if (getattr(dev, "status", None) or "").strip().lower() == "auth_error":
                return {
                    "device": dev,
                    "ok": False,
                    "auth_error": True,
                    "params": {},
                    "error": dev.last_error or "HTTP 401 (auth_error — bỏ qua)",
                }
            adapter = device_service.adapter_for_device(dev)
            try:
                params = await asyncio.wait_for(adapter.get_door_params(dev.door_count), timeout=15.0)
                if getattr(adapter, "auth_failed", False):
                    device_service.mark_device_auth_error(dev)
                    return {"device": dev, "ok": False, "auth_error": True, "params": {}, "error": dev.last_error}
                return {"device": dev, "ok": True, "auth_error": False, "params": params, "error": None}
            except Exception as e:
                if getattr(adapter, "auth_failed", False):
                    device_service.mark_device_auth_error(dev)
                return {
                    "device": dev,
                    "ok": False,
                    "auth_error": bool(getattr(adapter, "auth_failed", False)),
                    "params": {},
                    "error": str(e),
                }

    probe_results = await asyncio.gather(*(probe_one(d) for d in devices))

    devices_ok = 0
    doors_read = 0
    channels_matched_isapi = 0
    channels_updated = 0
    device_reports: list[dict] = []

    for pr in probe_results:
        dev: Device = pr["device"]
        labels = parse_door_labels(getattr(dev, "door_labels", None))
        ch_reports: list[dict] = []
        dev_changed = False

        if pr["ok"]:
            devices_ok += 1
            params: dict[int, dict[str, str]] = pr["params"]
            for ch in range(1, dev.door_count + 1):
                key = str(ch)
                cur = dict(labels.get(key) or {"code": "", "name": "", "room_no": "", "area": "", "isapi_door_name": ""})
                raw_name = ((params.get(ch) or {}).get("door_name") or "").strip()
                if raw_name:
                    doors_read += 1
                    if cur.get("isapi_door_name") != raw_name:
                        cur["isapi_door_name"] = raw_name
                        dev_changed = True
                matched = match_isapi_door_name(raw_name, device_host=dev.host) if raw_name else None
                if matched:
                    channels_matched_isapi += 1
                    is_custom = bool(cur.get("custom"))
                    for field in ("code", "name", "room_no", "area"):
                        if is_custom and field in ("code", "name"):
                            continue
                        if matched.get(field) != cur.get(field):
                            cur[field] = matched.get(field, "")
                            dev_changed = True
                            channels_updated += 1
                labels[key] = cur
                ch_reports.append({
                    "door_no": ch,
                    "isapi_door_name": cur.get("isapi_door_name", ""),
                    "code": cur.get("code", ""),
                    "room_no": cur.get("room_no", ""),
                    "matched_by_isapi": bool(matched),
                })

            if dev_changed:
                dev.door_labels = dump_door_labels(labels)
                db.add(dev)

        device_reports.append({
            "device_id": dev.id,
            "device_name": dev.name,
            "host": dev.host,
            "ok": pr["ok"],
            "auth_error": pr["auth_error"],
            "error": pr["error"],
            "channels": ch_reports,
        })

    await db.flush()

    # Reconcile all existing standard Access Groups against the refreshed device door_labels
    all_active_devices = list((await db.execute(select(Device).where(Device.is_active.is_(True)))).scalars().all())
    spec_by_name = {s["name"]: s for s in STANDARD_ACCESS_GROUPS}
    existing_groups = list((await db.execute(select(AccessGroup).order_by(AccessGroup.id))).scalars().all())

    groups_reconciled = 0
    groups_updated = 0
    total_doors_linked = 0
    all_unmapped: list[dict] = []

    for grp in existing_groups:
        spec = spec_by_name.get(grp.name)
        if spec is None:
            continue
        groups_reconciled += 1
        sorted_doors, unmapped = resolve_door_refs_for_devices(all_active_devices, spec.get("door_refs") or [])
        for um in unmapped:
            all_unmapped.append({"group": grp.name, **um})
        current_doors = set((await db.execute(
            select(AccessGroupDoor.device_id, AccessGroupDoor.door_no)
            .where(AccessGroupDoor.access_group_id == grp.id)
        )).all())
        if sorted_doors and current_doors != set(sorted_doors):
            await db.execute(delete(AccessGroupDoor).where(AccessGroupDoor.access_group_id == grp.id))
            for did, dno in sorted_doors:
                db.add(AccessGroupDoor(access_group_id=grp.id, device_id=did, door_no=dno))
            groups_updated += 1
        total_doors_linked += len(sorted_doors)

    await db.flush()
    logger.info(
        "Rescan & reconcile doors complete: devices_ok=%d/%d doors_read=%d matched=%d groups_reconciled=%d groups_updated=%d total_doors=%d",
        devices_ok, len(devices), doors_read, channels_matched_isapi, groups_reconciled, groups_updated, total_doors_linked,
    )
    return {
        "ok": True,
        "message": (
            f"Đã quét chỉ đọc {devices_ok}/{len(devices)} thiết bị · Đọc {doors_read} tên cửa ISAPI "
            f"({channels_matched_isapi} khớp trực tiếp) · Đối chiếu {groups_reconciled} nhóm "
            f"({groups_updated} nhóm cập nhật cửa, tổng {total_doors_linked} liên kết cửa)."
        ),
        "devices_scanned": len(devices),
        "devices_ok": devices_ok,
        "doors_read": doors_read,
        "channels_matched_isapi": channels_matched_isapi,
        "channels_updated": channels_updated,
        "groups_reconciled": groups_reconciled,
        "groups_updated": groups_updated,
        "total_doors_linked": total_doors_linked,
        "unmapped": all_unmapped,
        "devices": device_reports,
    }

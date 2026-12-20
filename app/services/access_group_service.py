import logging
import re
from datetime import datetime, timezone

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
        if not code:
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


async def apply_group(db: AsyncSession, group_id: int, actor: str = "",
                      device_ids: list[int] | None = None) -> dict | None:
    from app.services import person_service

    details = await get_group_details(db, group_id)
    if details is None:
        return None
    group: AccessGroup = details["group"]
    doors: list[AccessGroupDoor] = details["doors"]
    members: list[Person] = details["members"]
    doors_by_device: dict[int, list[int]] = {}
    for d in doors:
        if device_ids and d.device_id not in device_ids:
            continue
        doors_by_device.setdefault(d.device_id, []).append(int(d.door_no))
    if not doors_by_device:
        return {"group_id": group.id, "status": "no_doors", "ok": False,
                "message": "Nhóm chưa có cửa thiết bị nào", "devices": [],
                "members": len(members), "failed": 0}
    if not members:
        return {"group_id": group.id, "status": "no_members", "ok": False,
                "message": "Nhóm chưa có thành viên", "devices": [],
                "members": 0, "failed": 0}

    devices = {dev.id: dev for dev in (await db.execute(
        select(Device).where(Device.id.in_(list(doors_by_device.keys())))
    )).scalars().all()}
    plan_no = group.plan_template_no or "1"
    per_device = []
    total_fail = 0
    total_ok = 0
    for device_id, door_nos in sorted(doors_by_device.items()):
        dev = devices.get(device_id)
        if dev is None:
            total_fail += 1
            continue
        ok_count = 0
        fail_count = 0
        for person in members:
            res = await person_service.push_person_to_device(
                db, person, dev, door_rights=sorted(door_nos),
                plan_template_no=plan_no, action="apply_group",
            )
            if res["failures"] == 0:
                ok_count += 1
            else:
                fail_count += 1
        total_ok += ok_count
        total_fail += fail_count
        per_device.append({
            "device_id": dev.id, "device_name": dev.name, "doors": sorted(door_nos),
            "ok": ok_count, "failed": fail_count,
        })
        # Update person sync status summary where applied
        for person in members:
            person.sync_status = "synced" if fail_count == 0 else "partial"
            person.sync_message = f"Access Group '{group.name}' áp dụng tới {dev.name}"

    group.last_applied_at = datetime.now(timezone.utc)
    total = total_ok + total_fail
    if total_fail == 0:
        status = "success"
        group.sync_status = SYNC_STATUS_ALL_APPLIED
        message = f"Đã áp dụng tới {len(per_device)} thiết bị cho {len(members)} người"
    elif total_ok > 0:
        status = "partial"
        group.sync_status = SYNC_STATUS_PARTIALLY_APPLIED
        message = f"Áp dụng một phần: {total_ok}/{total} thành công"
    else:
        status = "failed"
        group.sync_status = SYNC_STATUS_APPLY_FAILED
        message = f"Áp dụng thất bại ({total_fail} lỗi)"
    group.last_apply_status = status
    group.last_apply_message = message
    for d in per_device:
        dev_status = "SUCCESS" if d["failed"] == 0 else ("PARTIAL" if d["ok"] > 0 else "FAILED")
        doors_lbl = ",".join(f"C{x}" for x in d["doors"])
        db.add(PersonSyncLog(
            device_id=d["device_id"],
            device_name=d["device_name"][:120],
            person_id=None,
            employee_no=None,
            action="apply_group_device",
            status=dev_status,
            message=f"{group.name}: {d['ok']}/{d['ok'] + d['failed']} thành công ({doors_lbl})",
        ))
    db.add(PersonSyncLog(
        device_id=None, device_name=", ".join(d["device_name"] for d in per_device)[:120],
        person_id=None, employee_no=None, action="apply_group", status=status.upper(),
        message=f"{group.name}: {message}",
    ))
    await db.flush()
    return {"group_id": group.id, "group_name": group.name, "status": status,
            "sync_status": group.sync_status, "sync_status_label": sync_status_label(group.sync_status),
            "ok": total_fail == 0,
            "message": message, "devices": per_device, "members": len(members),
            "ok_count": total_ok, "failed": total_fail}


async def apply_groups_bulk(
    db: AsyncSession,
    group_ids: list[int] | None = None,
    only_changes: bool = False,
    actor: str = "",
) -> dict:
    """Apply multiple Access Groups to their target devices.

    When `only_changes=True` (Apply Changes to Device), skips groups already in `all_applied`
    state and pushes only `to_be_applied`, `apply_failed`, or `partially_applied` groups.
    """
    q = select(AccessGroup).order_by(AccessGroup.id)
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
        return {
            "ok": True,
            "only_changes": only_changes,
            "total_candidates": 0,
            "skipped_all_applied": skipped_all_applied,
            "applied_ok": 0,
            "applied_partial": 0,
            "applied_failed": 0,
            "skipped_empty": 0,
            "message": msg,
            "results": [],
        }

    results: list[dict] = []
    applied_ok = 0
    applied_partial = 0
    applied_failed = 0
    skipped_empty = 0
    for g in targets:
        res = await apply_group(db, g.id, actor=actor)
        if res is None:
            continue
        results.append(res)
        st = res.get("status")
        if st == "success":
            applied_ok += 1
        elif st == "partial":
            applied_partial += 1
        elif st in ("no_doors", "no_members"):
            skipped_empty += 1
        else:
            applied_failed += 1

    ok_overall = applied_failed == 0 and applied_partial == 0
    mode_lbl = "Apply Changes" if only_changes else "Apply All"
    parts = [f"{mode_lbl}: {applied_ok}/{len(targets)} nhóm thành công"]
    if applied_partial:
        parts.append(f"{applied_partial} một phần")
    if applied_failed:
        parts.append(f"{applied_failed} lỗi")
    if skipped_empty:
        parts.append(f"{skipped_empty} nhóm trống cửa/thành viên")
    if skipped_all_applied:
        parts.append(f"bỏ qua {skipped_all_applied} nhóm đã All applied")
    return {
        "ok": ok_overall,
        "only_changes": only_changes,
        "total_candidates": len(targets),
        "skipped_all_applied": skipped_all_applied,
        "applied_ok": applied_ok,
        "applied_partial": applied_partial,
        "applied_failed": applied_failed,
        "skipped_empty": skipped_empty,
        "message": " · ".join(parts),
        "results": results,
    }


async def get_applying_status(db: AsyncSession, limit: int = 100) -> dict:
    """Return current Access Group sync summary plus recent Apply history entries."""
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

    return {
        "summary": summary,
        "groups": group_items,
        "logs": logs,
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
                    for field in ("code", "name", "room_no", "area"):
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

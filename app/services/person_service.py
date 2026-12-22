import asyncio
import base64
import csv
import inspect
import io
import logging
import os
import re
from collections import Counter
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.datetime_utils import ensure_aware_utc
from app.models.access_event import AccessEvent
from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.device import Device
from app.models.person import Person, PersonCard, PersonFingerprint
from app.models.person_folder import PersonFolder
from app.models.person_sync_log import PersonSyncLog
from app.services import folder_service

logger = logging.getLogger("hik-access")

ALLOWED_FINGER_TYPES = ("normalFP", "hijackFP", "duressFP", "patrolFP", "superFP", "dismissingFP")


def finger_type_label(finger_type: str | None) -> str:
    ft = (finger_type or "normalFP").strip()
    return {
        "normalFP": "Normal Fingerprint",
        "hijackFP": "Duress Fingerprint",
        "duressFP": "Duress Fingerprint",
        "patrolFP": "Patrol Fingerprint",
        "superFP": "Super Fingerprint",
        "dismissingFP": "Dismissing Fingerprint",
    }.get(ft, "Normal Fingerprint")


def fingerprint_to_dict(fp: PersonFingerprint) -> dict:
    """Serialize PersonFingerprint metadata WITHOUT raw template_data for lightweight API responses."""
    return {
        "id": fp.id,
        "person_id": fp.person_id,
        "finger_no": fp.finger_no,
        "finger_type": fp.finger_type,
        "label": finger_type_label(fp.finger_type),
        "quality": fp.quality,
        "source_device": fp.source_device,
        "has_template": bool(fp.template_data),
        "template_size": len(fp.template_data or ""),
        "created_at": fp.created_at.isoformat() if fp.created_at else None,
    }


def _normalize_fingerprint_input(item: dict, used_nos: set[int]) -> dict:
    tdata = str(item.get("template_data") or "").strip()
    if not tdata:
        raise ValueError("Dữ liệu mẫu vân tay (template_data) là bắt buộc")
    raw_fno = item.get("finger_no")
    if raw_fno in (None, ""):
        fno = next((n for n in range(1, 11) if n not in used_nos), None)
        if fno is None:
            raise ValueError("Nhân sự đã đủ tối đa 10 dấu vân tay")
    else:
        try:
            fno = int(raw_fno)
        except (TypeError, ValueError):
            raise ValueError("Số ngón tay (finger_no) phải là số từ 1 đến 10")
        if fno < 1 or fno > 10:
            raise ValueError("Số ngón tay (finger_no) phải nằm trong khoảng 1..10")
    ftype = str(item.get("finger_type") or "normalFP").strip() or "normalFP"
    if ftype not in ALLOWED_FINGER_TYPES:
        ftype = "normalFP"
    quality = item.get("quality")
    if quality in (None, ""):
        quality = None
    else:
        try:
            quality = max(0, min(int(quality), 100))
        except (TypeError, ValueError):
            quality = None
    source_device = (item.get("source_device") or "").strip()[:128] or None
    return {
        "finger_no": fno,
        "finger_type": ftype,
        "template_data": tdata,
        "quality": quality,
        "source_device": source_device,
    }


def parse_datetime_input(value) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=ZoneInfo(settings.timezone))
    return dt.astimezone(timezone.utc)


def format_device_datetime(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(ZoneInfo(settings.timezone)).strftime("%Y-%m-%dT%H:%M:%S")


def to_local_input(dt: datetime | None) -> str:
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(ZoneInfo(settings.timezone)).strftime("%Y-%m-%dT%H:%M")


async def get_person(db: AsyncSession, person_id: int) -> Person | None:
    return await db.get(Person, person_id)


async def get_by_employee_no(db: AsyncSession, employee_no: str) -> Person | None:
    result = await db.execute(select(Person).where(Person.employee_no == employee_no))
    return result.scalar_one_or_none()


_PREFIX_NUM_RE = re.compile(r"^(.*?)([0-9]+)$")


async def generate_next_employee_no(
    db: AsyncSession,
    exclude: set[str] | None = None,
) -> str:
    """Compute the next available employee_no based on existing persons.

    1. Purely numeric codes exist -> prefer 1..8-digit codes (avoiding accidental 10-digit
       card numbers), determine dominant zero-padding width (default 8 when 8-digit codes
       exist, unpadded when no zero-padded / 8-digit codes exist), return max + 1.
    2. Empty DB -> "00000001" (Hikvision 8-digit standard).
    3. Only prefixed codes with trailing digits (e.g. "NV0012", "NV0015") -> increment
       highest numeric suffix while preserving digit padding ("NV0016").
    4. Fallback -> "00000001".
    5. Always avoids collisions with existing DB codes and optional `exclude` set.
    """
    rows = (await db.execute(select(Person.employee_no))).scalars().all()
    existing = [str(r).strip() for r in rows if r is not None and str(r).strip()]
    existing_set = set(existing)
    if exclude:
        existing_set.update(str(x).strip() for x in exclude if x is not None and str(x).strip())

    def _next_unique_numeric(start_val: int, pad_width: int) -> str:
        val = start_val
        while True:
            cand = f"{val:0{pad_width}d}" if pad_width > 0 else str(val)
            if cand not in existing_set:
                return cand
            val += 1

    if not existing:
        return _next_unique_numeric(1, 8)

    all_numeric = [s for s in existing if s.isascii() and s.isdigit()]
    if all_numeric:
        standard_numeric = [s for s in all_numeric if 1 <= len(s) <= 8]
        numeric_codes = standard_numeric if standard_numeric else all_numeric
        max_val = max(int(s) for s in numeric_codes)

        zero_padded = [s for s in numeric_codes if len(s) > 1 and s.startswith("0")]
        if zero_padded:
            counts = Counter(len(s) for s in zero_padded)
            pad_width = max(counts.items(), key=lambda kv: (kv[1], kv[0] == 8, kv[0]))[0]
        elif any(len(s) == 8 for s in numeric_codes):
            pad_width = 8
        else:
            pad_width = 0

        return _next_unique_numeric(max_val + 1, pad_width)

    prefixed: list[tuple[int, int, str, str]] = []
    for s in existing:
        m = _PREFIX_NUM_RE.match(s)
        if m:
            prefix, digits = m.group(1), m.group(2)
            prefixed.append((int(digits), len(digits), prefix, s))
    if prefixed:
        max_num, num_width, prefix, _ = max(prefixed, key=lambda item: (item[0], item[1], item[3]))
        val = max_num + 1
        while True:
            cand = f"{prefix}{val:0{num_width}d}"
            if cand not in existing_set:
                return cand
            val += 1

    return _next_unique_numeric(1, 8)


async def _resolve_folder_ids(db: AsyncSession, folder_id: int) -> list[int]:
    return await folder_service._collect_descendants(db, folder_id)


def is_person_expired(person: Person, now: datetime | None = None) -> bool:
    if (person.status or "active").lower() != "active":
        return True
    if person.validity_end is not None:
        now_utc = ensure_aware_utc(now or datetime.now(timezone.utc))
        end_utc = ensure_aware_utc(person.validity_end)
        if end_utc is not None and now_utc is not None and end_utc < now_utc:
            return True
    return False


async def list_persons(
    db: AsyncSession,
    folder_id: int | None = None,
    unassigned: bool = False,
    q: str | None = None,
    page: int = 1,
    per_page: int = 25,
    include_subfolders: bool = True,
    group_id: int | None = None,
    credential: str | None = None,
    validity: str | None = None,
    sort_by: str = "id",
    sort_dir: str = "desc",
) -> dict:
    page = max(1, int(page or 1))
    per_page = max(1, min(int(per_page or 25), 5000))
    query = select(Person)
    if unassigned:
        query = query.where(Person.folder_id.is_(None))
    elif folder_id is not None:
        if include_subfolders:
            ids = await _resolve_folder_ids(db, folder_id)
            query = query.where(Person.folder_id.in_(ids))
        else:
            query = query.where(Person.folder_id == folder_id)
    if group_id is not None:
        query = query.where(
            Person.id.in_(
                select(AccessGroupMember.person_id).where(AccessGroupMember.access_group_id == int(group_id))
            )
        )
    cred = (credential or "").strip().lower()
    if cred == "has_card":
        query = query.where(Person.cards.any())
    elif cred == "no_card":
        query = query.where(~Person.cards.any())
    elif cred == "has_fp":
        query = query.where(Person.fingerprints.any())
    elif cred == "no_fp":
        query = query.where(~Person.fingerprints.any())
    elif cred == "has_face":
        query = query.where(and_(Person.face_image_path.is_not(None), Person.face_image_path != ""))
    elif cred == "no_face":
        query = query.where(or_(Person.face_image_path.is_(None), Person.face_image_path == ""))

    val_filter = (validity or "").strip().lower()
    now_utc = datetime.now(timezone.utc)
    if val_filter == "expired":
        query = query.where(
            or_(
                Person.status != "active",
                and_(Person.validity_end.is_not(None), Person.validity_end < now_utc),
            )
        )
    elif val_filter == "not_expired":
        query = query.where(
            and_(
                Person.status == "active",
                or_(Person.validity_end.is_(None), Person.validity_end >= now_utc),
            )
        )

    if q and q.strip():
        like = f"%{q.strip()}%"
        query = query.where(or_(
            Person.employee_no.ilike(like),
            Person.full_name.ilike(like),
            Person.phone.ilike(like),
            Person.email.ilike(like),
            Person.cards.any(PersonCard.card_no.ilike(like)),
        ))

    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar() or 0

    sb = (sort_by or "id").strip().lower()
    sd = (sort_dir or "desc").strip().lower()
    asc_order = sd == "asc"
    if sb == "folder_name":
        query = query.outerjoin(PersonFolder, PersonFolder.id == Person.folder_id)
        col = func.coalesce(PersonFolder.name, "")
    elif sb == "employee_no":
        col = Person.employee_no
    elif sb == "full_name":
        col = Person.full_name
    elif sb == "validity_end":
        col = Person.validity_end
    else:
        col = Person.id

    order_expr = col.asc() if asc_order else col.desc()
    rows = list((await db.execute(
        query.order_by(order_expr, Person.id.desc()).offset((page - 1) * per_page).limit(per_page)
    )).scalars().all())
    return {"items": rows, "total": total, "page": page, "per_page": per_page,
            "pages": max(1, (total + per_page - 1) // per_page)}


async def get_person_group_map(db: AsyncSession, person_ids: list[int]) -> dict[int, list[AccessGroup]]:
    if not person_ids:
        return {}
    result = await db.execute(
        select(AccessGroupMember.person_id, AccessGroup)
        .join(AccessGroup, AccessGroup.id == AccessGroupMember.access_group_id)
        .where(AccessGroupMember.person_id.in_(person_ids))
        .order_by(AccessGroup.name)
    )
    out: dict[int, list[AccessGroup]] = {}
    for pid, group in result.all():
        out.setdefault(pid, []).append(group)
    return out


async def create_person(
    db: AsyncSession,
    data: dict,
    card_numbers: list[str] | None = None,
    fingerprints: list[dict] | None = None,
) -> Person:
    raw_emp = (data.get("employee_no") or "").strip()[:32]
    auto_generated = not raw_emp
    full_name = (data.get("full_name") or "").strip()
    if not full_name:
        raise ValueError("Họ tên là bắt buộc")
    if not auto_generated:
        existing = await get_by_employee_no(db, raw_emp)
        if existing is not None:
            raise ValueError("Mã nhân viên đã tồn tại")
    folder_id = data.get("folder_id")
    if folder_id in ("", None):
        folder_id = None
    else:
        folder_id = int(folder_id)
        folder = await folder_service.get_folder(db, folder_id)
        if folder is None:
            raise ValueError("Thư mục không tồn tại")

    person: Person | None = None
    attempted: set[str] = set()
    max_attempts = 4 if auto_generated else 1
    for attempt in range(max_attempts):
        employee_no = (
            await generate_next_employee_no(db, exclude=attempted)
            if auto_generated
            else raw_emp
        )
        candidate_person = Person(
            employee_no=employee_no,
            full_name=full_name,
            gender=(data.get("gender") or None),
            folder_id=folder_id,
            phone=(data.get("phone") or "").strip() or None,
            email=(data.get("email") or "").strip() or None,
            status=data.get("status") or "active",
            validity_start=data.get("validity_start"),
            validity_end=data.get("validity_end"),
            pin=(data.get("pin") or "").strip() or None,
            note=(data.get("note") or "").strip() or None,
            face_image_path=data.get("face_image_path"),
            sync_status="pending",
        )
        try:
            async with db.begin_nested():
                db.add(candidate_person)
                await db.flush()
            person = candidate_person
            break
        except IntegrityError as exc:
            if not auto_generated or attempt >= max_attempts - 1:
                raise ValueError("Mã nhân viên đã tồn tại") from exc
            attempted.add(employee_no)
            logger.warning(
                "Auto-generated employee_no %s collided on flush (attempt %d/%d), retrying",
                employee_no,
                attempt + 1,
                max_attempts - 1,
            )
    assert person is not None
    seen: set[str] = set()
    for card in card_numbers or []:
        card_no = str(card).strip()
        if not card_no or card_no in seen:
            continue
        seen.add(card_no)
        existing_card = (await db.execute(
            select(PersonCard).where(PersonCard.card_no == card_no)
        )).scalar_one_or_none()
        if existing_card is not None:
            raise ValueError(f"Thẻ {card_no} đã được gán cho người khác")
        db.add(PersonCard(person_id=person.id, card_no=card_no, card_type="normalCard"))

    used_fnos: set[int] = set()
    for raw_fp in fingerprints or []:
        if not isinstance(raw_fp, dict):
            continue
        norm = _normalize_fingerprint_input(raw_fp, used_fnos)
        if norm["finger_no"] in used_fnos:
            raise ValueError(f"Trùng số ngón tay #{norm['finger_no']} trong danh sách vân tay")
        used_fnos.add(norm["finger_no"])
        db.add(PersonFingerprint(
            person_id=person.id,
            finger_no=norm["finger_no"],
            finger_type=norm["finger_type"],
            template_data=norm["template_data"],
            quality=norm["quality"],
            source_device=norm["source_device"],
        ))
    await db.flush()
    await db.refresh(person, ["cards", "fingerprints"])
    return person


async def update_person(db: AsyncSession, person_id: int, data: dict) -> Person | None:
    person = await db.get(Person, person_id)
    if person is None:
        return None
    if "full_name" in data:
        name = (data.get("full_name") or "").strip()
        if not name:
            raise ValueError("Họ tên là bắt buộc")
        person.full_name = name
    if "gender" in data:
        person.gender = data.get("gender") or None
    if "folder_id" in data:
        folder_id = data.get("folder_id")
        if folder_id in ("", None):
            person.folder_id = None
        else:
            folder = await folder_service.get_folder(db, int(folder_id))
            if folder is None:
                raise ValueError("Thư mục không tồn tại")
            person.folder_id = int(folder_id)
    for key in ("phone", "email", "note", "face_image_path"):
        if key in data:
            val = data.get(key)
            if isinstance(val, str):
                val = val.strip() or None
            setattr(person, key, val)
    if "status" in data:
        person.status = data.get("status") or "active"
    if "validity_start" in data:
        person.validity_start = data.get("validity_start")
    if "validity_end" in data:
        person.validity_end = data.get("validity_end")
    if "pin" in data:
        val = data.get("pin")
        if val not in (None, ""):
            person.pin = str(val).strip()
        elif data.get("clear_pin"):
            person.pin = None
    person.sync_status = "pending"
    person.sync_message = "Chờ đồng bộ"
    try:
        await db.flush()
        await db.refresh(person)
    except IntegrityError as e:
        await db.rollback()
        raise ValueError("Dữ liệu bị trùng (email/thẻ/mã nhân viên)") from e
    return person


async def delete_person(db: AsyncSession, person_id: int, delete_on_devices: bool = False) -> bool:
    person = await db.get(Person, person_id)
    if person is None:
        return False
    if delete_on_devices:
        from app.services.device_service import adapter_for_device, get_devices
        devices = await get_devices(db, active_only=True)
        for device in devices:
            try:
                adapter = adapter_for_device(device)
                for card in person.cards:
                    await adapter.delete_card(person.employee_no, card.card_no)
                await adapter.delete_face(person.employee_no)
                await adapter.delete_person(person.employee_no)
            except Exception as e:
                logger.warning("Delete person %s on %s error: %s", person.employee_no, device.name, e)
    for card in list(person.cards):
        await db.delete(card)
    for fp in list(person.fingerprints or []):
        await db.delete(fp)
    memberships = (await db.execute(
        select(AccessGroupMember).where(AccessGroupMember.person_id == person_id)
    )).scalars().all()
    for m in memberships:
        await db.delete(m)
    await db.delete(person)
    await db.flush()
    return True


async def add_card(db: AsyncSession, person_id: int, card_no: str, card_type: str = "normalCard",
                   note: str | None = None) -> PersonCard:
    person = await db.get(Person, person_id)
    if person is None:
        raise ValueError("Người không tồn tại")
    card_no = (card_no or "").strip()
    if not card_no:
        raise ValueError("Số thẻ là bắt buộc")
    existing = (await db.execute(select(PersonCard).where(PersonCard.card_no == card_no))).scalar_one_or_none()
    if existing is not None:
        if existing.person_id == person_id:
            raise ValueError("Thẻ đã thuộc người này")
        raise ValueError("Thẻ đã được gán cho người khác")
    card = PersonCard(person_id=person_id, card_no=card_no,
                      card_type=(card_type or "normalCard").strip(), note=(note or "").strip() or None)
    db.add(card)
    await db.flush()
    await db.refresh(card)
    person.sync_status = "pending"
    return card


async def remove_card(db: AsyncSession, person_id: int, card_id: int) -> bool:
    card = await db.get(PersonCard, card_id)
    if card is None or card.person_id != person_id:
        return False
    await db.delete(card)
    await db.flush()
    return True


async def list_fingerprints(db: AsyncSession, person_id: int) -> list[PersonFingerprint]:
    result = await db.execute(
        select(PersonFingerprint)
        .where(PersonFingerprint.person_id == person_id)
        .order_by(PersonFingerprint.finger_no)
    )
    return list(result.scalars().all())


async def add_fingerprint(db: AsyncSession, person_id: int, data: dict) -> PersonFingerprint:
    person = await db.get(Person, person_id)
    if person is None:
        raise ValueError("Người không tồn tại")
    existing_list = await list_fingerprints(db, person_id)
    used_nos = {f.finger_no for f in existing_list}
    norm = _normalize_fingerprint_input(data, used_nos)
    existing = next((f for f in existing_list if f.finger_no == norm["finger_no"]), None)
    if existing is not None:
        existing.finger_type = norm["finger_type"]
        existing.template_data = norm["template_data"]
        existing.quality = norm["quality"]
        existing.source_device = norm["source_device"]
        fp = existing
    else:
        fp = PersonFingerprint(
            person_id=person_id,
            finger_no=norm["finger_no"],
            finger_type=norm["finger_type"],
            template_data=norm["template_data"],
            quality=norm["quality"],
            source_device=norm["source_device"],
        )
        db.add(fp)
    person.sync_status = "pending"
    await db.flush()
    await db.refresh(fp)
    return fp


async def remove_fingerprint(db: AsyncSession, person_id: int, fp_id: int) -> bool:
    fp = await db.get(PersonFingerprint, fp_id)
    if fp is None or fp.person_id != person_id:
        return False
    await db.delete(fp)
    person = await db.get(Person, person_id)
    if person is not None:
        person.sync_status = "pending"
    await db.flush()
    return True


async def capture_fingerprint_from_device(
    db: AsyncSession,
    device_id: int,
    reader_no: int = 1,
    finger_no: int = 1,
    timeout: int = 20,
) -> dict:
    from app.services import device_service

    device = await db.get(Device, device_id)
    if device is None:
        raise ValueError("Thiết bị không tồn tại")
    if (getattr(device, "status", None) or "").strip().lower() == "auth_error":
        raise ValueError(f"Thiết bị {device.name} đang lỗi xác thực (HTTP 401)")
    adapter = device_service.adapter_for_device(device)
    res = await adapter.capture_fingerprint(
        reader_no=reader_no,
        finger_no=finger_no,
        timeout=float(timeout or 20),
    )
    if getattr(adapter, "auth_failed", False):
        device_service.mark_device_auth_error(device)
    res["device_id"] = device.id
    res["source_device"] = f"{device.name} ({device.host})"
    return res


def fingerprint_device_priority(d: Device) -> tuple:
    """Prioritize terminals exposing numOfFP (DS-K1T*) first, then DS-K1A* terminals, then controllers."""
    model = (d.model or "").upper()
    if "K1T" in model:
        tier = 0
    elif d.door_count == 0 or "K1A" in model:
        tier = 1
    else:
        tier = 2
    return (tier, d.name or "")


def _template_fingerprint_key(template_data: str) -> str:
    """Normalize fingerprint template for dedup: trim trailing 8 checksum bytes only on full-length templates."""
    tpl = (template_data or "").strip()
    return tpl[:-8] if len(tpl) > 24 else tpl


def _adapter_accepts_expected_count(adapter) -> bool:
    fn = getattr(adapter, "get_user_fingerprints", None)
    if fn is None:
        return False
    try:
        params = inspect.signature(fn).parameters
        return "expected_count" in params or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
    except (TypeError, ValueError):
        return False


async def pull_fingerprints_from_devices(
    db: AsyncSession,
    person_id: int,
    device_id: int | None = None,
) -> dict:
    from app.services import device_service

    person = await db.get(Person, person_id)
    if person is None:
        return None
    if device_id is not None:
        dev = await db.get(Device, device_id)
        if dev is None:
            raise ValueError("Thiết bị không tồn tại")
        devices = [dev]
    else:
        all_devs = list((await db.execute(
            select(Device).where(Device.is_active.is_(True)).order_by(Device.id)
        )).scalars().all())
        devices = sorted(
            [d for d in all_devs if (d.status or "").lower() != "auth_error"],
            key=fingerprint_device_priority,
        )

    found_by_fno: dict[int, dict] = {}
    found_cores: set[str] = set()
    scanned_devices: list[str] = []
    source_devices: list[str] = []
    for dev in devices:
        if (dev.status or "").lower() == "auth_error":
            continue
        adapter = device_service.adapter_for_device(dev)
        scanned_devices.append(dev.name)
        try:
            fps = await adapter.get_user_fingerprints(person.employee_no)
        except Exception as e:
            logger.warning("Pull fingerprints %s from %s failed: %s", person.employee_no, dev.name, e)
            fps = []
        if getattr(adapter, "auth_failed", False):
            device_service.mark_device_auth_error(dev)
            continue
        if fps:
            added_from_dev = False
            for fp in fps:
                tpl = (fp.get("template_data") or "").strip()
                if not tpl:
                    continue
                fno = int(fp.get("finger_no") or 1)
                core = _template_fingerprint_key(tpl)
                if fno not in found_by_fno and core not in found_cores:
                    found_by_fno[fno] = {
                        "finger_no": fno,
                        "finger_type": fp.get("finger_type") or "normalFP",
                        "template_data": tpl,
                        "source_device": dev.name,
                    }
                    found_cores.add(core)
                    added_from_dev = True
            if added_from_dev and dev.name not in source_devices:
                source_devices.append(dev.name)
            # Stop early automatically once we already gathered 2+ distinct fingerprints
            if device_id is None and len(found_by_fno) >= 2:
                break

    existing_map = {f.finger_no: f for f in await list_fingerprints(db, person.id)}
    added = 0
    updated = 0
    for fno, fp_data in sorted(found_by_fno.items()):
        cur = existing_map.get(fno)
        if cur is None:
            db.add(PersonFingerprint(
                person_id=person.id,
                finger_no=fno,
                finger_type=fp_data["finger_type"],
                template_data=fp_data["template_data"],
                source_device=fp_data["source_device"],
            ))
            added += 1
        else:
            cur.template_data = fp_data["template_data"]
            cur.finger_type = fp_data["finger_type"]
            cur.source_device = fp_data["source_device"]
            updated += 1
    await db.flush()
    fps_after = await list_fingerprints(db, person.id)
    if found_by_fno:
        msg = (
            f"Đã lấy {len(found_by_fno)} vân tay từ {', '.join(source_devices)} "
            f"(+{added} mới, {updated} cập nhật)"
        )
    else:
        msg = f"Không tìm thấy mẫu vân tay nào của {person.employee_no} trên {len(scanned_devices)} thiết bị đã kiểm tra"
    return {
        "ok": bool(found_by_fno),
        "fetched": len(found_by_fno),
        "added": added,
        "updated": updated,
        "source_devices": source_devices,
        "scanned_count": len(scanned_devices),
        "fingerprints": [fingerprint_to_dict(f) for f in fps_after],
        "message": msg,
    }


async def get_person_device_rights(db: AsyncSession, person_id: int) -> dict[int, dict]:
    """Compute per-device door rights/plan from the person's active access groups."""
    result = await db.execute(
        select(AccessGroupDoor.device_id, AccessGroupDoor.door_no, AccessGroup.plan_template_no)
        .join(AccessGroup, AccessGroup.id == AccessGroupDoor.access_group_id)
        .join(AccessGroupMember, AccessGroupMember.access_group_id == AccessGroup.id)
        .where(AccessGroupMember.person_id == person_id, AccessGroup.is_active.is_(True))
    )
    rights: dict[int, dict] = {}
    for device_id, door_no, plan_no in result.all():
        entry = rights.setdefault(device_id, {"doors": set(), "plans": {}})
        entry["doors"].add(int(door_no))
        entry["plans"].setdefault(int(door_no), str(plan_no or "1"))
    for entry in rights.values():
        entry["doors"] = sorted(entry["doors"])
    return rights


async def _sync_log(db: AsyncSession, device: Device, person: Person | None, action: str,
                    status: str, message: str, employee_no: str | None = None) -> PersonSyncLog:
    entry = PersonSyncLog(
        device_id=device.id if device else None,
        device_name=device.name if device else None,
        person_id=person.id if person else None,
        employee_no=(employee_no or (person.employee_no if person else None)),
        action=action,
        status=status,
        message=(message or "")[:2000],
    )
    db.add(entry)
    await db.flush()
    return entry


async def push_person_to_device(db: AsyncSession, person: Person, device: Device,
                                door_rights: list[int] | None = None,
                                plan_template_no: str | None = None,
                                action: str = "sync") -> dict:
    from app.services import access_group_service
    from app.services.device_service import adapter_for_device

    adapter = adapter_for_device(device)
    plan_map: dict[int, str] = {}
    if door_rights is None:
        rights = await get_person_device_rights(db, person.id)
        entry = rights.get(device.id)
        if entry and entry["doors"]:
            door_rights = entry["doors"]
            plan_map = entry["plans"]
        else:
            door_rights = [1]
    door_rights = sorted({int(d) for d in door_rights if int(d) >= 1}) or [1]
    default_plan = str(plan_template_no or "1")
    if not plan_map:
        plan_map = {d: default_plan for d in door_rights}
    v_start = format_device_datetime(person.validity_start)
    v_end = format_device_datetime(person.validity_end)
    results: list[dict] = []
    pending_logs: list[tuple[str, str, str]] = []
    failures = 0
    skipped = 0

    face_bytes = b""
    if person.face_image_path and getattr(device, "supports_face", None) is not False:
        try:
            rel = person.face_image_path.replace("\\", "/").lstrip("/")
            full_path = os.path.join("app", "static", rel)
            if os.path.isfile(full_path):
                with open(full_path, "rb") as f:
                    face_bytes = f.read()
        except Exception as e:
            logger.warning("Read face file %s error: %s", person.face_image_path, e)

    async with access_group_service.device_write_lock(device):
        # 1) UserInfo (Modify if exists, Record as fallback)
        user_ok = False
        try:
            user_ok = await adapter.update_person(
                person.employee_no, person.full_name,
                validity_start=v_start, validity_end=v_end,
                door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                pin=person.pin, gender=person.gender,
            )
            if not user_ok and not getattr(adapter, "auth_failed", False):
                user_ok = await adapter.create_person(
                    person.employee_no, person.full_name,
                    validity_start=v_start, validity_end=v_end,
                    door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                    pin=person.pin, gender=person.gender,
                )
                msg = f"user {'created' if user_ok else 'create failed'} (doors {','.join(map(str, door_rights))})"
            else:
                msg = f"user {'updated' if user_ok else 'update failed'} (doors {','.join(map(str, door_rights))})"
        except Exception as e:
            user_ok = False
            msg = f"user error: {e}"
        if not user_ok:
            ad_err = getattr(adapter, "last_error", None)
            if ad_err and ad_err not in msg:
                msg = f"{msg} — {ad_err}"
        results.append({"action": "user", "ok": user_ok})
        if user_ok:
            pending_logs.append((f"{action}_user", "success", msg))
        else:
            failures += 1
            pending_logs.append((f"{action}_user", "failed", msg))

        # 2) Cards
        if user_ok:
            for card in list(person.cards):
                try:
                    card_ok = await adapter.set_card(
                        person.employee_no, card.card_no, card.card_type or "normalCard",
                        full_name=person.full_name, validity_start=v_start, validity_end=v_end,
                        door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                        pin=person.pin, gender=person.gender,
                    )
                    cmsg = f"card {card.card_no} {'synced' if card_ok else 'failed'}"
                    if not card_ok:
                        ad_err = getattr(adapter, "last_error", None)
                        if ad_err and ad_err not in cmsg:
                            cmsg = f"{cmsg} — {ad_err}"
                except Exception as e:
                    card_ok = False
                    cmsg = f"card {card.card_no} error: {e}"
                results.append({"action": "card", "card_no": card.card_no, "ok": card_ok})
                if card_ok:
                    pending_logs.append((f"{action}_card", "success", cmsg))
                else:
                    failures += 1
                    pending_logs.append((f"{action}_card", "failed", cmsg))

        # 3) Face image (fast-skip if device has no FDLib / supports_face=False)
        if person.face_image_path and getattr(device, "supports_face", None) is not False:
            if face_bytes:
                try:
                    face_res = await adapter.upload_face_detailed(
                        person.employee_no, image_bytes=face_bytes,
                        filename=os.path.basename(person.face_image_path),
                    )
                except Exception as e:
                    face_res = {"ok": False, "skipped": False, "message": str(e)}
                status = "success" if face_res.get("ok") else ("skipped" if face_res.get("skipped") else "failed")
                results.append({"action": "face", "ok": bool(face_res.get("ok")),
                                "skipped": bool(face_res.get("skipped"))})
                pending_logs.append((f"{action}_face", status, face_res.get("message") or status))
                if status == "skipped":
                    skipped += 1
                elif status == "failed":
                    failures += 1
            else:
                skipped += 1
                pending_logs.append((f"{action}_face", "skipped", "Face file not found on server"))

        # 4) Fingerprints (skip gracefully if device does not support FingerPrintCfg)
        if user_ok and (person.fingerprints or []) and hasattr(adapter, "push_user_fingerprint"):
            reader_nos = sorted({r for d in door_rights for r in (2 * d - 1, 2 * d)}) if device.door_count > 1 else [1]
            for fp in list(person.fingerprints):
                try:
                    fp_res = await adapter.push_user_fingerprint(
                        person.employee_no,
                        fp.finger_no,
                        fp.template_data,
                        card_reader_nos=reader_nos,
                        finger_type=fp.finger_type or "normalFP",
                    )
                except Exception as e:
                    fp_res = {"ok": False, "skipped": False, "message": str(e)}
                fp_status = "success" if fp_res.get("ok") else ("skipped" if fp_res.get("skipped") else "failed")
                results.append({
                    "action": "fingerprint",
                    "finger_no": fp.finger_no,
                    "ok": bool(fp_res.get("ok")),
                    "skipped": bool(fp_res.get("skipped")),
                })
                pending_logs.append((f"{action}_fingerprint", fp_status, fp_res.get("message") or fp_status))
                if fp_status == "skipped":
                    skipped += 1
                elif fp_status == "failed":
                    failures += 1

    for log_act, log_st, log_msg in pending_logs:
        await _sync_log(db, device, person, log_act, log_st, log_msg)

    return {"device_id": device.id, "device_name": device.name, "ok": failures == 0,
            "failures": failures, "skipped": skipped, "results": results}


async def _push_person_snapshot_to_device(
    person_snap: dict,
    device: Device,
    door_rights: list[int],
    plan_map: dict[int, str],
    default_plan: str,
    action: str = "sync",
) -> dict:
    """Execute ISAPI calls against a single device without touching AsyncSession (safe for asyncio.gather)."""
    from app.services import access_group_service
    from app.services.device_service import adapter_for_device

    adapter = adapter_for_device(device)
    emp_no = person_snap["employee_no"]
    full_name = person_snap["full_name"]
    v_start = person_snap["v_start"]
    v_end = person_snap["v_end"]
    pin = person_snap["pin"]
    gender = person_snap["gender"]
    cards = person_snap["cards"]
    fingerprints = person_snap["fingerprints"]
    face_bytes = person_snap["face_bytes"]
    face_filename = person_snap["face_filename"]
    has_face_path = person_snap["has_face_path"]

    results: list[dict] = []
    logs: list[tuple[str, str, str]] = []
    failures = 0
    skipped = 0

    async with access_group_service.device_write_lock(device):
        user_ok = False
        try:
            user_ok = await adapter.update_person(
                emp_no, full_name,
                validity_start=v_start, validity_end=v_end,
                door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                pin=pin, gender=gender,
            )
            if not user_ok and not getattr(adapter, "auth_failed", False):
                user_ok = await adapter.create_person(
                    emp_no, full_name,
                    validity_start=v_start, validity_end=v_end,
                    door_rights=door_rights, right_plan=plan_map, plan_template_no=default_plan,
                    pin=pin, gender=gender,
                )
                msg = f"user {'created' if user_ok else 'create failed'} (doors {','.join(map(str, door_rights))})"
            else:
                msg = f"user {'updated' if user_ok else 'update failed'} (doors {','.join(map(str, door_rights))})"
        except Exception as e:
            user_ok = False
            msg = f"user error: {e}"
        if not user_ok:
            ad_err = getattr(adapter, "last_error", None)
            if ad_err and ad_err not in msg:
                msg = f"{msg} — {ad_err}"
        results.append({"action": "user", "ok": user_ok})
        if user_ok:
            logs.append((f"{action}_user", "success", msg))
        else:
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
                results.append({"action": "card", "card_no": card_no, "ok": card_ok})
                if card_ok:
                    logs.append((f"{action}_card", "success", cmsg))
                else:
                    failures += 1
                    logs.append((f"{action}_card", "failed", cmsg))

        if has_face_path and getattr(device, "supports_face", None) is not False:
            if face_bytes:
                try:
                    face_res = await adapter.upload_face_detailed(
                        emp_no, image_bytes=face_bytes, filename=face_filename,
                    )
                except Exception as e:
                    face_res = {"ok": False, "skipped": False, "message": str(e)}
                fstatus = "success" if face_res.get("ok") else ("skipped" if face_res.get("skipped") else "failed")
                results.append({"action": "face", "ok": bool(face_res.get("ok")),
                                "skipped": bool(face_res.get("skipped"))})
                logs.append((f"{action}_face", fstatus, face_res.get("message") or fstatus))
                if fstatus == "skipped":
                    skipped += 1
                elif fstatus == "failed":
                    failures += 1
            else:
                skipped += 1
                logs.append((f"{action}_face", "skipped", "Face file not found on server"))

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
                results.append({
                    "action": "fingerprint",
                    "finger_no": fno,
                    "ok": bool(fp_res.get("ok")),
                    "skipped": bool(fp_res.get("skipped")),
                })
                logs.append((f"{action}_fingerprint", fp_status, fp_res.get("message") or fp_status))
                if fp_status == "skipped":
                    skipped += 1
                elif fp_status == "failed":
                    failures += 1

    return {
        "device": device,
        "device_id": device.id,
        "device_name": device.name,
        "doors": door_rights,
        "ok": failures == 0,
        "failures": failures,
        "skipped": skipped,
        "results": results,
        "logs": logs,
    }


def _build_person_snapshot(person: Person) -> dict:
    face_bytes = b""
    face_filename = ""
    if person.face_image_path:
        try:
            rel = person.face_image_path.replace("\\", "/").lstrip("/")
            full_path = os.path.join("app", "static", rel)
            face_filename = os.path.basename(person.face_image_path)
            if os.path.isfile(full_path):
                with open(full_path, "rb") as f:
                    face_bytes = f.read()
        except Exception as e:
            logger.warning("Read face file %s error: %s", person.face_image_path, e)
    return {
        "employee_no": person.employee_no,
        "full_name": person.full_name,
        "v_start": format_device_datetime(person.validity_start),
        "v_end": format_device_datetime(person.validity_end),
        "pin": person.pin,
        "gender": person.gender,
        "cards": [(c.card_no, c.card_type or "normalCard") for c in list(person.cards or [])],
        "fingerprints": [
            (fp.finger_no, fp.finger_type or "normalFP", fp.template_data)
            for fp in list(person.fingerprints or [])
        ],
        "has_face_path": bool(person.face_image_path),
        "face_bytes": face_bytes,
        "face_filename": face_filename,
    }


async def sync_person_to_devices(
    db: AsyncSession,
    person_id: int,
    device_ids: list[int] | None = None,
    action: str = "sync_person",
    revoke_device_ids: list[int] | None = None,
) -> dict | None:
    """Fast parallel sync for a single person across all relevant AC devices."""
    person = await db.get(Person, person_id)
    if person is None:
        return None
    rights = await get_person_device_rights(db, person_id)
    devices: list[Device] = []
    if device_ids is not None:
        if device_ids:
            result = await db.execute(select(Device).where(Device.id.in_(device_ids)))
            devices = list(result.scalars().all())
    elif rights:
        result = await db.execute(select(Device).where(Device.id.in_(list(rights.keys()))))
        devices = list(result.scalars().all())
    else:
        result = await db.execute(select(Device).where(Device.is_active.is_(True), Device.door_count > 0))
        devices = list(result.scalars().all())

    if not devices and not revoke_device_ids:
        person.sync_status = "none"
        person.sync_message = "Không có thiết bị đích"
        await db.flush()
        return {
            "person_id": person.id,
            "employee_no": person.employee_no,
            "devices": [],
            "revoked_devices": [],
            "ok": False,
            "message": "Không có thiết bị để đồng bộ",
            "synced": 0,
            "failed": 0,
            "skipped": 0,
        }

    snap = _build_person_snapshot(person)
    tasks = []
    for device in devices:
        entry = rights.get(device.id)
        if entry and entry["doors"]:
            d_rights = sorted({int(d) for d in entry["doors"] if int(d) >= 1}) or [1]
            p_map = dict(entry["plans"])
        else:
            d_rights = [1]
            p_map = {1: "1"}
        tasks.append(_push_person_snapshot_to_device(snap, device, d_rights, p_map, "1", action=action))

    raw_results = await asyncio.gather(*tasks) if tasks else []
    device_results = []
    total_failures = 0
    total_skipped = 0
    for r in raw_results:
        dev = r["device"]
        for log_act, log_st, log_msg in r["logs"]:
            await _sync_log(db, dev, person, log_act, log_st, log_msg)
        device_results.append({
            "device_id": r["device_id"],
            "device_name": r["device_name"],
            "doors": r["doors"],
            "ok": r["ok"],
            "failures": r["failures"],
            "skipped": r["skipped"],
            "results": r["results"],
        })
        total_failures += r["failures"]
        total_skipped += r["skipped"]

    revoked_results = []
    if revoke_device_ids:
        target_set = {d.id for d in devices}
        rev_ids = [int(i) for i in revoke_device_ids if int(i) not in target_set]
        if rev_ids:
            rev_devs = list((await db.execute(select(Device).where(Device.id.in_(rev_ids)))).scalars().all())
            revoked_results = await _revoke_snapshot_on_devices(db, person, snap, rev_devs)

    revoke_failures = sum(1 for r in revoked_results if not r.get("ok"))
    if devices:
        if total_failures == 0:
            person.sync_status = "synced"
            person.sync_message = "Đã đồng bộ tới " + ", ".join(d.name for d in devices)
            if total_skipped:
                person.sync_message += f" (bỏ qua {total_skipped} mục không hỗ trợ)"
        elif total_failures < len(device_results):
            person.sync_status = "partial"
            person.sync_message = f"Lỗi {total_failures} mục trên thiết bị"
        else:
            person.sync_status = "failed"
            person.sync_message = f"Đồng bộ thất bại ({total_failures} lỗi)"
        summary_status = (
            "COMPLETED" if total_failures == 0
            else ("PARTIAL" if total_failures < len(device_results) else "FAILED")
        )
        db.add(PersonSyncLog(
            device_id=None,
            device_name=", ".join(d.name for d in devices)[:120],
            person_id=person.id,
            employee_no=person.employee_no,
            action=action,
            status=summary_status,
            message=person.sync_message,
        ))
    elif revoked_results:
        person.sync_status = "synced" if revoke_failures == 0 else "partial"
        person.sync_message = (
            "Đã thu hồi trên " + ", ".join(r["device_name"] for r in revoked_results)
            if revoke_failures == 0
            else f"Thu hồi lỗi trên {revoke_failures}/{len(revoked_results)} thiết bị"
        )
    await db.flush()
    ok_overall = (total_failures == 0) and (revoke_failures == 0)
    return {
        "person_id": person.id,
        "employee_no": person.employee_no,
        "devices": device_results,
        "revoked_devices": revoked_results,
        "ok": ok_overall,
        "synced": len(devices) - sum(1 for r in device_results if r["failures"]),
        "failed": sum(1 for r in device_results if r["failures"]) + revoke_failures,
        "skipped": total_skipped,
        "message": person.sync_message or "Hoàn tất",
    }


async def _revoke_snapshot_on_devices(
    db: AsyncSession,
    person: Person,
    snap: dict,
    devices: list[Device],
) -> list[dict]:
    from app.services import access_group_service
    from app.services.device_service import adapter_for_device

    async def _revoke_one(dev: Device) -> dict:
        async with access_group_service.device_write_lock(dev):
            adapter = adapter_for_device(dev)
            errors: list[str] = []
            for card_no, _ in snap["cards"]:
                try:
                    await adapter.delete_card(snap["employee_no"], card_no)
                except Exception as e:
                    errors.append(f"card {card_no}: {e}")
            try:
                await adapter.delete_face(snap["employee_no"])
            except Exception as e:
                errors.append(f"face: {e}")
            ok = False
            try:
                ok = bool(await adapter.delete_person(snap["employee_no"]))
            except Exception as e:
                errors.append(f"user: {e}")
            msg = "Đã thu hồi khỏi thiết bị" if ok else ("; ".join(errors) or "Không xóa được trên thiết bị")
            return {
                "device": dev,
                "device_id": dev.id,
                "device_name": dev.name,
                "ok": ok,
                "message": msg,
            }

    raw = await asyncio.gather(*(_revoke_one(d) for d in devices)) if devices else []
    out = []
    for r in raw:
        await _sync_log(db, r["device"], person, "revoke_person", "success" if r["ok"] else "failed", r["message"])
        out.append({
            "device_id": r["device_id"],
            "device_name": r["device_name"],
            "ok": r["ok"],
            "message": r["message"],
        })
    return out


async def sync_person(db: AsyncSession, person_id: int, device_ids: list[int] | None = None,
                      action: str = "sync_person") -> dict | None:
    return await sync_person_to_devices(db, person_id, device_ids=device_ids, action=action)


async def revoke_person_access(
    db: AsyncSession,
    person: Person,
    device_ids: list[int] | None = None,
    deactivate_person: bool = True,
    remove_from_groups: bool = True,
    delete_on_devices: bool = True,
) -> dict:
    """Revoke a person's access groups and optionally delete/revoke on all relevant AC controllers."""
    from app.services.access_group_service import SYNC_STATUS_TO_BE_APPLIED

    # Find devices currently associated with this person (from groups + sync logs)
    target_device_ids: set[int] = set()
    if device_ids:
        target_device_ids.update(int(i) for i in device_ids)
    else:
        rights = await get_person_device_rights(db, person.id)
        target_device_ids.update(rights.keys())
        log_dev_ids = (await db.execute(
            select(PersonSyncLog.device_id)
            .where(PersonSyncLog.person_id == person.id, PersonSyncLog.device_id.is_not(None))
            .distinct()
        )).scalars().all()
        target_device_ids.update(int(i) for i in log_dev_ids if i is not None)

    removed_group_ids: list[int] = []
    if remove_from_groups:
        memberships = list((await db.execute(
            select(AccessGroupMember).where(AccessGroupMember.person_id == person.id)
        )).scalars().all())
        for m in memberships:
            removed_group_ids.append(m.access_group_id)
            await db.delete(m)
        if removed_group_ids:
            groups = (await db.execute(
                select(AccessGroup).where(AccessGroup.id.in_(removed_group_ids))
            )).scalars().all()
            for g in groups:
                g.sync_status = SYNC_STATUS_TO_BE_APPLIED

    if deactivate_person:
        person.status = "inactive"
        person.validity_end = datetime.now(timezone.utc)

    revoked_devices: list[dict] = []
    if delete_on_devices and target_device_ids:
        devs = list((await db.execute(
            select(Device).where(Device.id.in_(sorted(target_device_ids)), Device.is_active.is_(True))
        )).scalars().all())
        snap = _build_person_snapshot(person)
        revoked_devices = await _revoke_snapshot_on_devices(db, person, snap, devs)

    ok_count = sum(1 for r in revoked_devices if r["ok"])
    fail_count = sum(1 for r in revoked_devices if not r["ok"])
    person.sync_status = "revoked" if fail_count == 0 else "partial"
    person.sync_message = (
        f"Đã thu hồi quyền ({len(removed_group_ids)} nhóm, {ok_count}/{len(revoked_devices)} thiết bị)"
    )
    await db.flush()
    return {
        "ok": fail_count == 0,
        "person_id": person.id,
        "employee_no": person.employee_no,
        "full_name": person.full_name,
        "deactivated": deactivate_person,
        "removed_groups_count": len(removed_group_ids),
        "removed_group_ids": removed_group_ids,
        "devices": revoked_devices,
        "revoked_ok": ok_count,
        "revoked_failed": fail_count,
        "message": person.sync_message,
    }


async def bulk_delete_persons(
    db: AsyncSession,
    person_ids: list[int],
    delete_on_devices: bool = False,
) -> dict:
    ids = sorted({int(i) for i in (person_ids or []) if str(i).strip().isdigit()})
    if not ids:
        raise ValueError("Chưa chọn nhân sự nào để xóa")
    deleted_ids: list[int] = []
    deleted_emps: list[str] = []
    for pid in ids:
        p = await db.get(Person, pid)
        if p is None:
            continue
        emp = p.employee_no
        if await delete_person(db, pid, delete_on_devices=delete_on_devices):
            deleted_ids.append(pid)
            deleted_emps.append(emp)
    return {
        "deleted": len(deleted_ids),
        "deleted_ids": deleted_ids,
        "deleted_employee_nos": deleted_emps,
        "delete_on_devices": delete_on_devices,
    }


async def bulk_change_folder(
    db: AsyncSession,
    person_ids: list[int],
    folder_id: int | None,
) -> dict:
    ids = sorted({int(i) for i in (person_ids or []) if str(i).strip().isdigit()})
    if not ids:
        raise ValueError("Chưa chọn nhân sự nào")
    target_folder_name = None
    if folder_id is not None:
        folder = await folder_service.get_folder(db, int(folder_id))
        if folder is None:
            raise ValueError("Thư mục đích không tồn tại")
        target_folder_name = folder.name
        folder_id = folder.id
    persons = list((await db.execute(select(Person).where(Person.id.in_(ids)))).scalars().all())
    for p in persons:
        p.folder_id = folder_id
    await db.flush()
    return {
        "updated": len(persons),
        "folder_id": folder_id,
        "folder_name": target_folder_name or "Chưa phân loại",
    }


async def set_person_groups(
    db: AsyncSession,
    person_id: int,
    group_ids: list[int],
    replace: bool = True,
) -> dict:
    from app.services.access_group_service import SYNC_STATUS_TO_BE_APPLIED

    person = await db.get(Person, person_id)
    if person is None:
        raise ValueError("Nhân sự không tồn tại")
    target_ids = sorted({int(i) for i in (group_ids or []) if str(i).strip().isdigit()})
    if target_ids:
        found = set((await db.execute(
            select(AccessGroup.id).where(AccessGroup.id.in_(target_ids))
        )).scalars().all())
        missing = [i for i in target_ids if i not in found]
        if missing:
            raise ValueError(f"Access Group không tồn tại: {missing}")

    existing_rows = list((await db.execute(
        select(AccessGroupMember).where(AccessGroupMember.person_id == person_id)
    )).scalars().all())
    existing_ids = {r.access_group_id for r in existing_rows}
    target_set = set(target_ids)
    touched_group_ids: set[int] = set()

    removed = 0
    if replace:
        for row in existing_rows:
            if row.access_group_id not in target_set:
                touched_group_ids.add(row.access_group_id)
                await db.delete(row)
                removed += 1

    added = 0
    for gid in target_ids:
        if gid not in existing_ids:
            db.add(AccessGroupMember(access_group_id=gid, person_id=person_id))
            touched_group_ids.add(gid)
            added += 1

    if touched_group_ids:
        groups = (await db.execute(
            select(AccessGroup).where(AccessGroup.id.in_(touched_group_ids))
        )).scalars().all()
        for g in groups:
            g.sync_status = SYNC_STATUS_TO_BE_APPLIED
        person.sync_status = "pending"
    await db.flush()
    final_ids = sorted(target_set if replace else (existing_ids | target_set))
    return {"person_id": person_id, "added": added, "removed": removed, "group_ids": final_ids}


async def bulk_assign_groups(
    db: AsyncSession,
    person_ids: list[int],
    group_ids: list[int],
    replace: bool = False,
    sync_to_devices: bool = False,
) -> dict:
    p_ids = sorted({int(i) for i in (person_ids or []) if str(i).strip().isdigit()})
    g_ids = sorted({int(i) for i in (group_ids or []) if str(i).strip().isdigit()})
    if not p_ids:
        raise ValueError("Chưa chọn nhân sự nào")
    if not g_ids and not replace:
        raise ValueError("Chưa chọn Access Group nào")

    total_added = 0
    total_removed = 0
    updated_persons = 0
    for pid in p_ids:
        p = await db.get(Person, pid)
        if p is None:
            continue
        res = await set_person_groups(db, pid, g_ids, replace=replace)
        total_added += res["added"]
        total_removed += res["removed"]
        updated_persons += 1

    sync_results = []
    if sync_to_devices:
        for pid in p_ids:
            sres = await sync_person_to_devices(db, pid, action="bulk_assign_sync")
            if sres is not None:
                sync_results.append({
                    "person_id": pid,
                    "employee_no": sres["employee_no"],
                    "ok": sres["ok"],
                    "synced": sres["synced"],
                    "failed": sres["failed"],
                    "message": sres["message"],
                })

    return {
        "ok": all(r["ok"] for r in sync_results) if sync_results else True,
        "updated_persons": updated_persons,
        "added_links": total_added,
        "removed_links": total_removed,
        "sync_to_devices": sync_to_devices,
        "sync_results": sync_results,
    }


async def get_person_access_summary(db: AsyncSession, person_id: int) -> dict | None:
    from app.services.factory_catalog import parse_door_labels

    person = await db.get(Person, person_id)
    if person is None:
        return None
    groups = list((await db.execute(
        select(AccessGroup)
        .join(AccessGroupMember, AccessGroupMember.access_group_id == AccessGroup.id)
        .where(AccessGroupMember.person_id == person_id)
        .order_by(AccessGroup.name)
    )).scalars().all())
    group_ids = [g.id for g in groups]
    door_rows = []
    if group_ids:
        door_rows = list((await db.execute(
            select(AccessGroupDoor)
            .where(AccessGroupDoor.access_group_id.in_(group_ids))
            .order_by(AccessGroupDoor.device_id, AccessGroupDoor.door_no)
        )).scalars().all())
    device_ids = {d.device_id for d in door_rows}
    devices = {}
    if device_ids:
        devs = (await db.execute(select(Device).where(Device.id.in_(device_ids)))).scalars().all()
        devices = {d.id: d for d in devs}

    doors_by_group: dict[int, list[dict]] = {}
    unique_doors: dict[tuple[int, int], dict] = {}
    for dr in door_rows:
        dev = devices.get(dr.device_id)
        labels = parse_door_labels(getattr(dev, "door_labels", None)) if dev else {}
        entry = labels.get(str(dr.door_no)) or {}
        code = (entry.get("code") or "").strip() or (f"{dev.name}:C{dr.door_no}" if dev else f"#{dr.device_id}:C{dr.door_no}")
        label = (entry.get("label") or entry.get("name") or "").strip()
        info = {
            "device_id": dr.device_id,
            "device_name": dev.name if dev else f"#{dr.device_id}",
            "device_host": dev.host if dev else "",
            "device_online": bool(dev.is_online) if dev else False,
            "area_name": (dev.area_name or "") if dev else "",
            "door_no": dr.door_no,
            "door_code": code,
            "door_label": label,
        }
        doors_by_group.setdefault(dr.access_group_id, []).append(info)
        unique_doors[(dr.device_id, dr.door_no)] = info

    return {
        "person_id": person.id,
        "employee_no": person.employee_no,
        "full_name": person.full_name,
        "groups": [
            {
                "id": g.id,
                "name": g.name,
                "is_active": g.is_active,
                "plan_template_no": g.plan_template_no,
                "door_count": len(doors_by_group.get(g.id, [])),
                "doors": doors_by_group.get(g.id, []),
            }
            for g in groups
        ],
        "total_doors": len(unique_doors),
        "doors": list(unique_doors.values()),
    }


async def save_face_base64(db: AsyncSession, person: Person, image_base64: str) -> str:
    from pathlib import Path
    from uuid import uuid4
    from app.core.security import detect_image_extension

    raw = (image_base64 or "").strip()
    if not raw:
        raise ValueError("Thiếu dữ liệu ảnh Base64")
    if raw.startswith("data:"):
        _, _, b64_part = raw.partition(",")
        raw = b64_part
    try:
        content = base64.b64decode(raw, validate=True)
    except Exception as e:
        raise ValueError("Chuỗi ảnh Base64 không hợp lệ") from e
    if not content:
        raise ValueError("Ảnh rỗng")
    if len(content) > 5 * 1024 * 1024:
        raise ValueError("Ảnh quá lớn (tối đa 5MB)")
    ext = detect_image_extension(content)
    if ext is None:
        raise ValueError("Định dạng ảnh không hợp lệ (chỉ hỗ trợ JPEG, PNG, WEBP thật)")
    dest_dir = Path("app") / "static" / "uploads" / "faces"
    dest_dir.mkdir(parents=True, exist_ok=True)
    filename = f"face_{uuid4().hex}{ext}"
    (dest_dir / filename).write_bytes(content)
    person.face_image_path = f"uploads/faces/{filename}"
    person.sync_status = "pending"
    db.add(person)
    await db.flush()
    return person.face_image_path


async def delete_face_image(db: AsyncSession, person: Person) -> bool:
    from pathlib import Path

    if not person.face_image_path:
        return False
    rel = person.face_image_path.replace("\\", "/").lstrip("/")
    faces_root = (Path("app") / "static" / "uploads" / "faces").resolve()
    full_path = (Path("app") / "static" / rel).resolve()
    try:
        if full_path.is_relative_to(faces_root) and full_path.is_file():
            full_path.unlink()
    except OSError:
        pass
    person.face_image_path = None
    person.sync_status = "pending"
    db.add(person)
    await db.flush()
    return True


async def get_recent_card_swipes(db: AsyncSession, limit: int = 15) -> list[dict]:
    cap = max(1, min(int(limit or 15), 50))
    rows = list((await db.execute(
        select(AccessEvent)
        .where(AccessEvent.card_no.is_not(None), AccessEvent.card_no != "")
        .order_by(AccessEvent.id.desc())
        .limit(cap * 3)
    )).scalars().all())
    # Map card_no -> owner if already assigned
    card_nos = list({(e.card_no or "").strip() for e in rows if (e.card_no or "").strip()})
    owner_map: dict[str, dict] = {}
    if card_nos:
        crows = (await db.execute(
            select(PersonCard.card_no, Person.id, Person.employee_no, Person.full_name)
            .join(Person, Person.id == PersonCard.person_id)
            .where(PersonCard.card_no.in_(card_nos))
        )).all()
        for cno, pid, emp, name in crows:
            owner_map[cno] = {"person_id": pid, "employee_no": emp, "full_name": name}

    seen: set[str] = set()
    out: list[dict] = []
    for ev in rows:
        cno = (ev.card_no or "").strip()
        if not cno or cno in seen:
            continue
        seen.add(cno)
        ts = ev.event_time or ev.timestamp
        out.append({
            "card_no": cno,
            "device_id": ev.device_id,
            "device_name": ev.device_name or "--",
            "door_no": ev.door_no,
            "event_time": ts.isoformat() if ts else None,
            "event_label": ev.event_label or ev.event_type or "",
            "assigned_to": owner_map.get(cno),
        })
        if len(out) >= cap:
            break
    return out


async def export_persons_csv(
    db: AsyncSession,
    folder_id: int | None = None,
    unassigned: bool = False,
    include_subfolders: bool = True,
    q: str | None = None,
    group_id: int | None = None,
    credential: str | None = None,
    validity: str | None = None,
) -> str:
    data = await list_persons(
        db,
        folder_id=folder_id,
        unassigned=unassigned,
        q=q,
        page=1,
        per_page=10000,
        include_subfolders=include_subfolders,
        group_id=group_id,
        credential=credential,
        validity=validity,
        sort_by="employee_no",
        sort_dir="asc",
    )
    items = data["items"]
    folders = {f.id: f.name for f in (await db.execute(select(PersonFolder))).scalars().all()}
    group_map = await get_person_group_map(db, [p.id for p in items])

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "employee_no", "full_name", "gender", "organization", "cards",
        "phone", "email", "status", "validity_start", "validity_end",
        "access_groups", "note",
    ])
    for p in items:
        cards_str = ";".join(c.card_no for c in (p.cards or []))
        groups_str = ";".join(g.name for g in group_map.get(p.id, []))
        writer.writerow([
            p.employee_no,
            p.full_name,
            p.gender or "",
            folders.get(p.folder_id, ""),
            cards_str,
            p.phone or "",
            p.email or "",
            p.status or "active",
            format_device_datetime(p.validity_start) or "",
            format_device_datetime(p.validity_end) or "",
            groups_str,
            p.note or "",
        ])
    return buf.getvalue()


def sample_import_csv() -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "employee_no", "full_name", "gender", "organization", "cards",
        "phone", "email", "status", "validity_start", "validity_end",
        "access_groups", "note",
    ])
    writer.writerow([
        "NV00101", "Nguyễn Văn Mẫu", "male", "Kiểm nghiệm", "2519001122",
        "0901234567", "mau@company.local", "active", "2026-01-01T00:00:00", "2036-01-01T23:59:59",
        "", "Nhân viên mẫu",
    ])
    return buf.getvalue()


async def import_persons_csv(db: AsyncSession, csv_text: str) -> dict:
    clean = (csv_text or "").lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(clean))
    if not reader.fieldnames:
        raise ValueError("File CSV rỗng hoặc không có dòng tiêu đề")

    # Build lookup caches
    all_folders = list((await db.execute(select(PersonFolder))).scalars().all())
    folder_by_lower = {f.name.strip().lower(): f for f in all_folders}
    all_groups = list((await db.execute(select(AccessGroup))).scalars().all())
    group_by_lower = {g.name.strip().lower(): g for g in all_groups}

    created = 0
    updated = 0
    cards_added = 0
    groups_assigned = 0
    errors: list[str] = []
    total_rows = 0

    for idx, raw_row in enumerate(reader, start=2):
        # Normalize keys (case-insensitive, strip whitespace)
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw_row.items() if k is not None}
        emp_no = (row.get("employee_no") or row.get("person_id") or row.get("ma_nv") or "").strip()[:32]
        full_name = (row.get("full_name") or row.get("name") or row.get("ho_ten") or "").strip()
        if not emp_no and not full_name:
            continue
        total_rows += 1
        if not emp_no or not full_name:
            errors.append(f"Dòng {idx}: thiếu employee_no hoặc full_name")
            continue

        org_name = (row.get("organization") or row.get("folder") or row.get("department") or "").strip()
        folder_id = None
        if org_name:
            f_obj = folder_by_lower.get(org_name.lower())
            if f_obj is None:
                f_obj = await folder_service.create_folder(db, org_name)
                folder_by_lower[org_name.lower()] = f_obj
            folder_id = f_obj.id

        gender_raw = (row.get("gender") or "").lower()
        gender = "male" if gender_raw in ("male", "nam", "m") else ("female" if gender_raw in ("female", "nu", "nữ", "f") else None)
        status_val = (row.get("status") or "active").lower()
        if status_val not in ("active", "inactive"):
            status_val = "active"
        v_start = parse_datetime_input(row.get("validity_start"))
        v_end = parse_datetime_input(row.get("validity_end"))

        person = await get_by_employee_no(db, emp_no)
        if person is None:
            person = Person(
                employee_no=emp_no,
                full_name=full_name,
                gender=gender,
                folder_id=folder_id,
                phone=row.get("phone") or None,
                email=row.get("email") or None,
                status=status_val,
                validity_start=v_start,
                validity_end=v_end,
                note=row.get("note") or None,
                sync_status="pending",
            )
            db.add(person)
            await db.flush()
            created += 1
        else:
            person.full_name = full_name
            if gender:
                person.gender = gender
            if folder_id is not None:
                person.folder_id = folder_id
            if row.get("phone"):
                person.phone = row["phone"]
            if row.get("email"):
                person.email = row["email"]
            if row.get("status"):
                person.status = status_val
            if v_start:
                person.validity_start = v_start
            if v_end:
                person.validity_end = v_end
            if row.get("note"):
                person.note = row["note"]
            person.sync_status = "pending"
            await db.flush()
            updated += 1

        # Cards
        raw_cards = row.get("cards") or row.get("card_no") or ""
        if raw_cards:
            parts = [c.strip() for c in raw_cards.replace(",", ";").split(";") if c.strip()]
            for cno in parts:
                existing_card = (await db.execute(
                    select(PersonCard).where(PersonCard.card_no == cno)
                )).scalar_one_or_none()
                if existing_card is None:
                    db.add(PersonCard(person_id=person.id, card_no=cno, card_type="normalCard"))
                    await db.flush()
                    cards_added += 1
                elif existing_card.person_id != person.id:
                    errors.append(f"Dòng {idx}: thẻ {cno} đã thuộc nhân sự khác")

        # Access Groups
        raw_groups = row.get("access_groups") or ""
        if raw_groups:
            g_names = [g.strip() for g in raw_groups.split(";") if g.strip()]
            matched_gids = [group_by_lower[gn.lower()].id for gn in g_names if gn.lower() in group_by_lower]
            if matched_gids:
                res = await set_person_groups(db, person.id, matched_gids, replace=False)
                groups_assigned += res["added"]

    await db.flush()
    return {
        "ok": True,
        "total_rows": total_rows,
        "created": created,
        "updated": updated,
        "cards_added": cards_added,
        "groups_assigned": groups_assigned,
        "errors": errors[:30],
    }


async def import_persons_from_device(
    db: AsyncSession,
    device: Device,
    actor: str = "",
    target_folder_id: int | None = None,
    include_persons: bool = True,
    include_cards: bool = True,
    include_fingerprints: bool = False,
    fp_synced_emps: dict[str, int] | None = None,
) -> dict:
    from app.services import device_service

    result = {
        "device_id": device.id,
        "device_name": device.name,
        "host": device.host,
        "created": 0,
        "updated": 0,
        "cards_added": 0,
        "cards_skipped": 0,
        "fingerprints_added": 0,
        "fingerprints_skipped": 0,
        "fingerprints_persons": 0,
        "fp_device_count": None,
        "skipped": 0,
        "total_users": 0,
        "total_cards": 0,
        "error": None,
    }
    if (getattr(device, "status", None) or "").strip().lower() == "auth_error":
        result["error"] = "Bỏ qua: thiết bị đang ở trạng thái auth_error (401 Circuit Breaker)"
        return result

    adapter = device_service.adapter_for_device(device)
    try:
        users = await adapter.fetch_persons()
    except Exception as e:
        result["error"] = f"Không đọc được người dùng: {e}"
        await _sync_log(db, device, None, "import", "failed", result["error"])
        return result
    if getattr(adapter, "auth_failed", False):
        device_service.mark_device_auth_error(device)
        result["error"] = "Lỗi xác thực HTTP 401"
        await _sync_log(db, device, None, "import", "failed", result["error"])
        return result

    cards: list[dict] = []
    if include_cards:
        try:
            cards = await adapter.fetch_cards()
        except Exception as e:
            logger.warning("Import cards from %s failed: %s", device.name, e)
            cards = []

    result["total_users"] = len(users)
    result["total_cards"] = len(cards)
    if not users and not cards:
        result["error"] = "Không có người dùng trên thiết bị hoặc thiết bị không hỗ trợ"
        await _sync_log(db, device, None, "import", "failed", result["error"])
        return result

    assigned_folder_id: int | None = None
    if target_folder_id is not None:
        tf = await folder_service.get_folder(db, int(target_folder_id))
        if tf is not None:
            assigned_folder_id = tf.id

    cards_by_emp: dict[str, list[dict]] = {}
    for c in cards:
        emp = str(c.get("employeeNo") or "").strip()
        if emp:
            cards_by_emp.setdefault(emp, []).append(c)

    # Decide smartly whether this device actually has fingerprints before querying per user
    should_pull_fp = False
    is_terminal_dev = False
    if include_fingerprints and hasattr(adapter, "get_user_fingerprints"):
        model = (device.model or "").upper()
        is_terminal_dev = device.door_count == 0 or "K1A" in model or "K1T" in model
        fp_count = None
        if hasattr(adapter, "get_fingerprint_count"):
            try:
                fp_count = await adapter.get_fingerprint_count()
            except Exception:
                fp_count = None
        result["fp_device_count"] = fp_count
        if fp_count is not None:
            should_pull_fp = fp_count > 0
        else:
            has_num_fp_field = any(
                isinstance(u, dict) and ("numOfFP" in u or "numOfFingerPrint" in u)
                for u in users
            )
            if has_num_fp_field:
                should_pull_fp = any(
                    int(u.get("numOfFP") or u.get("numOfFingerPrint") or 0) > 0
                    for u in users if isinstance(u, dict)
                )
            elif is_terminal_dev:
                should_pull_fp = True
            elif hasattr(adapter, "get_fingerprint_capabilities"):
                try:
                    caps = await adapter.get_fingerprint_capabilities()
                    should_pull_fp = bool(caps.get("supported"))
                except Exception:
                    should_pull_fp = False

    fp_persons_touched: set[int] = set()
    fp_consecutive_errors = 0
    fp_probe_empty_count = 0
    fp_any_found_on_device = False
    adapter_takes_expected = _adapter_accepts_expected_count(adapter) if should_pull_fp else False
    emp_to_user: dict[str, dict] = {}
    for u in users:
        eno = str(u.get("employeeNo") or "").strip()[:32]
        if eno:
            emp_to_user[eno] = u

    # Union of employee numbers from users + cards
    all_emps = list(emp_to_user.keys())
    for eno in cards_by_emp.keys():
        if eno not in emp_to_user:
            all_emps.append(eno)

    # Phase 1 (Read-only DB + HTTP): query existing persons/fingerprints and pull all needed
    # fingerprint templates BEFORE opening any SQLite write transaction so background workers
    # (alert_stream, poller, SQL sync, backup) never encounter 'database is locked'.
    existing_persons_by_emp: dict[str, Person] = {}
    existing_fps_by_pid: dict[int, list[PersonFingerprint]] = {}
    if all_emps:
        p_rows = (await db.execute(
            select(Person).where(Person.employee_no.in_(all_emps))
        )).scalars().all()
        for p_row in p_rows:
            existing_persons_by_emp[p_row.employee_no] = p_row
        if should_pull_fp and existing_persons_by_emp:
            pids = [p.id for p in existing_persons_by_emp.values()]
            fp_rows = (await db.execute(
                select(PersonFingerprint)
                .where(PersonFingerprint.person_id.in_(pids))
                .order_by(PersonFingerprint.finger_no)
            )).scalars().all()
            for fp_row in fp_rows:
                existing_fps_by_pid.setdefault(fp_row.person_id, []).append(fp_row)

    fetched_fps_by_emp: dict[str, list[dict]] = {}
    expected_fp_by_emp: dict[str, int | None] = {}
    if should_pull_fp:
        for emp_no in all_emps:
            if not should_pull_fp:
                break
            person_existing = existing_persons_by_emp.get(emp_no)
            if not include_persons and person_existing is None:
                continue
            user = emp_to_user.get(emp_no) or {}
            expected_fp: int | None = None
            u_fp_hint = user.get("numOfFP") if "numOfFP" in user else user.get("numOfFingerPrint")
            if u_fp_hint is not None:
                try:
                    expected_fp = int(u_fp_hint)
                except (TypeError, ValueError):
                    expected_fp = None
            expected_fp_by_emp[emp_no] = expected_fp
            if expected_fp is not None and expected_fp <= 0:
                continue

            existing_list = existing_fps_by_pid.get(person_existing.id, []) if person_existing else []
            existing_count = len(existing_list)
            if expected_fp is not None:
                if existing_count >= expected_fp:
                    if fp_synced_emps is not None:
                        fp_synced_emps[emp_no] = max(fp_synced_emps.get(emp_no, 0), existing_count)
                    continue
            else:
                if fp_synced_emps is not None and fp_synced_emps.get(emp_no, 0) >= 1:
                    continue
                if existing_count >= 2:
                    if fp_synced_emps is not None:
                        fp_synced_emps[emp_no] = max(fp_synced_emps.get(emp_no, 0), existing_count)
                    continue

            try:
                if adapter_takes_expected:
                    fps = await adapter.get_user_fingerprints(emp_no, expected_count=expected_fp)
                else:
                    fps = await adapter.get_user_fingerprints(emp_no)
                if getattr(adapter, "auth_failed", False):
                    device_service.mark_device_auth_error(device)
                    should_pull_fp = False
                    break
                if getattr(adapter, "last_fp_error", False):
                    fp_consecutive_errors += 1
                    if fp_consecutive_errors >= 3:
                        logger.info("Skipping remaining fingerprint queries on %s after %d errors", device.name, fp_consecutive_errors)
                        should_pull_fp = False
                    continue
                fp_consecutive_errors = 0
                if fps:
                    fp_any_found_on_device = True
                    fetched_fps_by_emp[emp_no] = fps
                elif not is_terminal_dev and not fp_any_found_on_device:
                    fp_probe_empty_count += 1
                    if fp_probe_empty_count >= 5:
                        should_pull_fp = False
            except Exception as e:
                fp_consecutive_errors += 1
                if fp_consecutive_errors >= 3:
                    should_pull_fp = False
                logger.debug("Import fingerprints %s from %s skipped: %s", emp_no, device.name, e)

    # Phase 2 (Fast DB write burst): persist persons, cards, and fetched fingerprints
    for emp_no in all_emps:
        user = emp_to_user.get(emp_no) or {}
        name = (user.get("name") or "").strip() or f"User {emp_no}"
        valid = user.get("Valid") or {}
        v_start = parse_datetime_input(valid.get("beginTime")) if isinstance(valid, dict) else None
        v_end = parse_datetime_input(valid.get("endTime")) if isinstance(valid, dict) else None
        enabled = valid.get("enable", True) if isinstance(valid, dict) else True
        gender = user.get("gender")
        if gender not in ("male", "female"):
            gender = None

        person = existing_persons_by_emp.get(emp_no)
        if include_persons:
            if person is None:
                person = Person(
                    employee_no=emp_no, full_name=name, gender=gender,
                    folder_id=assigned_folder_id, status="active" if enabled else "inactive",
                    validity_start=v_start, validity_end=v_end,
                    sync_status="synced", sync_message=f"Nhập từ {device.name}",
                )
                db.add(person)
                await db.flush()
                await db.refresh(person)
                existing_persons_by_emp[emp_no] = person
                result["created"] += 1
            elif user:
                if name and person.full_name != name:
                    person.full_name = name
                if gender and not person.gender:
                    person.gender = gender
                if v_start:
                    person.validity_start = v_start
                if v_end:
                    person.validity_end = v_end
                person.status = "active" if enabled else "inactive"
                if assigned_folder_id is not None:
                    person.folder_id = assigned_folder_id
                person.sync_status = "synced"
                person.sync_message = f"Cập nhật từ {device.name}"
                result["updated"] += 1
        elif person is None:
            result["skipped"] += 1
            continue

        if include_cards:
            for card in cards_by_emp.get(emp_no, []):
                card_no = str(card.get("cardNo") or "").strip()[:32]
                if not card_no:
                    continue
                existing = (await db.execute(
                    select(PersonCard).where(PersonCard.card_no == card_no)
                )).scalar_one_or_none()
                if existing is not None:
                    result["cards_skipped"] += 1
                    continue
                db.add(PersonCard(
                    person_id=person.id, card_no=card_no,
                    card_type=(card.get("cardType") or "normalCard"),
                    note=f"Nhập từ {device.name}",
                ))
                await db.flush()
                result["cards_added"] += 1

        fps = fetched_fps_by_emp.get(emp_no)
        if fps:
            existing_list = existing_fps_by_pid.get(person.id, [])
            existing_by_fno = {f.finger_no: f for f in existing_list}
            existing_cores = {
                _template_fingerprint_key(f.template_data)
                for f in existing_list
                if f.template_data
            }
            for fp in fps:
                tpl = (fp.get("template_data") or "").strip()
                if not tpl:
                    continue
                fno = int(fp.get("finger_no") or 1)
                tpl_key = _template_fingerprint_key(tpl)
                # Canonical iVMS-4200 merge: deduplicate strictly by (person_id, finger_no)
                # and ignore identical templates with differing trailing checksum bytes
                if fno in existing_by_fno or tpl_key in existing_cores:
                    result["fingerprints_skipped"] += 1
                    continue
                new_fp = PersonFingerprint(
                    person_id=person.id,
                    finger_no=fno,
                    finger_type=fp.get("finger_type") or "normalFP",
                    template_data=tpl,
                    source_device=device.name,
                )
                db.add(new_fp)
                existing_by_fno[fno] = new_fp
                existing_cores.add(tpl_key)
                existing_fps_by_pid.setdefault(person.id, []).append(new_fp)
                fp_persons_touched.add(person.id)
                result["fingerprints_added"] += 1
            await db.flush()
            final_fp_count = len(existing_by_fno)
            expected_fp = expected_fp_by_emp.get(emp_no)
            if fp_synced_emps is not None:
                if expected_fp is not None and final_fp_count >= expected_fp:
                    fp_synced_emps[emp_no] = max(fp_synced_emps.get(emp_no, 0), final_fp_count)
                elif expected_fp is None and final_fp_count >= 2:
                    fp_synced_emps[emp_no] = max(fp_synced_emps.get(emp_no, 0), final_fp_count)

    result["fingerprints_persons"] = len(fp_persons_touched)
    fp_note = (
        f", {result['fingerprints_added']} vân tay ({result['fingerprints_persons']} người)"
        if result["fingerprints_added"]
        else ""
    )
    summary = (
        f"Nhập {result['created']} mới, {result['updated']} cập nhật, "
        f"{result['cards_added']} thẻ mới{fp_note} từ {device.name}"
    )
    await _sync_log(db, device, None, "import_summary", "success", summary)
    result["message"] = summary
    return result


def person_to_dict(person: Person, folder_name: str | None = None,
                   groups: list | None = None) -> dict:
    fps = list(getattr(person, "fingerprints", None) or [])
    expired = is_person_expired(person)
    return {
        "id": person.id,
        "employee_no": person.employee_no,
        "full_name": person.full_name,
        "gender": person.gender,
        "folder_id": person.folder_id,
        "folder_name": folder_name,
        "phone": person.phone,
        "email": person.email,
        "status": person.status,
        "is_expired": expired,
        "validity_status": "expired" if expired else "not_expired",
        "validity_start": person.validity_start.isoformat() if person.validity_start else None,
        "validity_end": person.validity_end.isoformat() if person.validity_end else None,
        "has_pin": bool(person.pin),
        "note": person.note,
        "face_image_path": person.face_image_path,
        "sync_status": person.sync_status,
        "sync_message": person.sync_message,
        "cards": [{"id": c.id, "card_no": c.card_no, "card_type": c.card_type, "note": c.note}
                  for c in (person.cards or [])],
        "fingerprints": [fingerprint_to_dict(f) for f in fps],
        "fingerprint_count": len(fps),
        "groups": [{"id": g.id, "name": g.name} for g in (groups or [])],
    }


async def get_sync_logs(db: AsyncSession, limit: int = 50, employee_no: str | None = None,
                        device_id: int | None = None) -> list[PersonSyncLog]:
    query = select(PersonSyncLog).order_by(PersonSyncLog.id.desc()).limit(max(1, min(limit, 500)))
    if employee_no:
        query = query.where(PersonSyncLog.employee_no == employee_no)
    if device_id:
        query = query.where(PersonSyncLog.device_id == device_id)
    result = await db.execute(query)
    return list(result.scalars().all())

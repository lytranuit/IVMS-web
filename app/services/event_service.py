import asyncio
import csv
import hashlib
import io
import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from weakref import WeakKeyDictionary

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.datetime_utils import ensure_aware_utc, to_local
from app.models.access_event import AccessEvent
from app.models.device import Device
from app.models.device_sync_log import DeviceSyncLog
from app.models.person import Person, PersonCard

logger = logging.getLogger("hik-access")

SYNC_CONCURRENCY = 14
SYNC_DEVICE_TIMEOUT_SECONDS = 300.0
_SQLITE_IN_CHUNK = 300
# 40 rows x 22 columns = 880 bind parameters (< 999 legacy SQLite limit and << 32,766 modern limit)
_INSERT_BATCH_SIZE = 40

_EMPTY_EMPLOYEE_MARKERS = frozenset({"", "--", "none", "null", "undefined", "admin", "system"})
_EMPTY_CARD_MARKERS = frozenset({"", "--", "none", "null", "undefined"})

# Event-loop-scoped asyncio.Lock shared across Manual Sync, Poller, Fast-Poll, AlertStream, and Webhook
_EVENT_WRITE_LOCKS: "WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock]" = WeakKeyDictionary()


def get_event_write_lock() -> asyncio.Lock:
    """Return a shared asyncio.Lock bound to the current running event loop to serialize event DB writes."""
    loop = asyncio.get_running_loop()
    lock = _EVENT_WRITE_LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _EVENT_WRITE_LOCKS[loop] = lock
    return lock


@dataclass(frozen=True, slots=True)
class PersonRef:
    employee_no: str
    full_name: str
    primary_card_no: str | None = None


def normalize_event_employee_no(raw: object) -> str | None:
    """Normalize raw employee_no from a device event; return None for empty/placeholder/system values."""
    if raw is None:
        return None
    val = str(raw).strip()
    if not val:
        return None
    if val.lower() in _EMPTY_EMPLOYEE_MARKERS:
        return None
    if val.lstrip("0") == "":
        return None
    return val


def normalize_event_card_no(raw: object) -> str | None:
    """Normalize raw card_no from a device event; return None for empty/placeholder values."""
    if raw is None:
        return None
    val = str(raw).strip()
    if not val:
        return None
    if val.lower() in _EMPTY_CARD_MARKERS:
        return None
    if val.lstrip("0") == "":
        return None
    return val

# Common Hikvision AccessControl major/minor codes (aligned with HCNetSDK / ISAPI MAJOR_EVENT=5)
EVENT_LABELS: dict[tuple[int, int], str] = {
    (5, 1): "Thẻ hợp lệ / Mở cửa",
    (5, 2): "Thẻ + mật khẩu hợp lệ",
    (5, 3): "Sai mật khẩu thẻ",
    (5, 4): "Hết thời gian nhập mật khẩu",
    (5, 5): "Quá số lần nhập mật khẩu",
    (5, 6): "Không có quyền mở cửa (thiếu quyền cửa)",
    (5, 7): "Ngoài khung giờ cho phép",
    (5, 8): "Thẻ / tài khoản đã hết hạn",
    (5, 9): "Thẻ chưa đăng ký / Không hợp lệ",
    (5, 10): "Lỗi chống quay vòng (Anti-passback)",
    (5, 11): "Cửa liên động chưa đóng",
    (5, 21): "Cửa mở",
    (5, 22): "Cửa đóng",
    (5, 23): "Nhấn nút mở cửa (Exit)",
    (5, 24): "Nhả nút mở cửa (Exit)",
    (5, 25): "Cánh cửa mở",
    (5, 26): "Cánh cửa đóng",
    (5, 27): "Mở cửa bất thường",
    (5, 28): "Cửa mở quá thời gian",
    (5, 37): "Từ chối truy cập (không có quyền)",
    (5, 38): "Xác thực thành công / Mở cửa",
    (5, 39): "Vân tay không khớp (Xác thực thất bại)",
    (5, 40): "Thẻ + vân tay hợp lệ",
    (5, 41): "Thẻ + vân tay thất bại",
    (5, 42): "Thẻ + vân tay hết thời gian",
    (5, 43): "Thẻ + vân tay + mật khẩu hợp lệ",
    (5, 44): "Thẻ + vân tay + mật khẩu thất bại",
    (5, 46): "Vân tay + mật khẩu hợp lệ",
    (5, 47): "Vân tay + mật khẩu thất bại",
    (5, 49): "Không tồn tại vân tay trên đầu đọc",
    (5, 75): "Xác thực khuôn mặt thành công",
    (5, 76): "Xác thực khuôn mặt thất bại",
    (5, 77): "Mã NV + vân tay hợp lệ",
    (5, 78): "Mã NV + vân tay thất bại",
    (3, 1028): "Thay đổi cấu hình thiết bị",
    (3, 1049): "Đăng nhập từ xa",
    (3, 1050): "Đăng xuất từ xa",
}

GRANTED_MINORS = {1, 2, 38, 40, 43, 46, 75, 77}
DENIED_MINORS = {3, 4, 5, 6, 7, 8, 9, 10, 11, 37, 39, 41, 42, 44, 45, 47, 48, 49, 76, 78, 79}

MAJOR_LABELS = {
    1: "Báo động",
    2: "Ngoại lệ",
    3: "Thao tác hệ thống",
    5: "Sự kiện truy cập",
}


def label_for(major: int | None, minor: int | None) -> str:
    try:
        mj = int(major or 0)
        mn = int(minor or 0)
    except (TypeError, ValueError):
        return "Sự kiện"
    if (mj, mn) in EVENT_LABELS:
        return EVENT_LABELS[(mj, mn)]
    major_label = MAJOR_LABELS.get(mj, f"Major {mj}")
    return f"{major_label} (minor {mn})"


def event_kind(major: int | None, minor: int | None) -> str:
    try:
        mj = int(major) if major is not None else 5
        mn = int(minor or 0)
    except (TypeError, ValueError):
        return "EVENT"
    if mj != 5:
        return "EVENT"
    if mn in GRANTED_MINORS:
        return "ACCESS_GRANTED"
    if mn in DENIED_MINORS:
        return "ACCESS_DENIED"
    return "EVENT"


def parse_event_time(value: str | datetime | None) -> datetime:
    if isinstance(value, datetime):
        return ensure_aware_utc(value)
    if not value:
        return datetime.now(timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return datetime.now(timezone.utc)
    return ensure_aware_utc(dt)


def _candidate_employee_nos(emp_no: str | None) -> list[str]:
    """Return candidate employee_no keys covering both unpadded ('463') and 8-digit ('00000463') forms."""
    raw = str(emp_no or "").strip()
    if not raw:
        return []
    candidates: list[str] = [raw]
    if raw.isdigit():
        padded = raw.zfill(8)
        if padded not in candidates:
            candidates.append(padded)
        stripped = raw.lstrip("0") or "0"
        if stripped not in candidates:
            candidates.append(stripped)
    return candidates


def _candidate_card_nos(card_no: str | None) -> list[str]:
    raw = str(card_no or "").strip()
    if not raw:
        return []
    candidates: list[str] = [raw]
    if raw.isdigit():
        stripped = raw.lstrip("0")
        if stripped and stripped not in candidates:
            candidates.append(stripped)
    return candidates


async def _find_person_for_event(
    db: AsyncSession,
    employee_no: str | None,
    card_no: str | None,
    person_cache: dict[str, Person | None] | None = None,
) -> Person | None:
    """Resolve a Person record by employee_no (raw/zfill(8)/stripped) or card_no."""
    emp_candidates = _candidate_employee_nos(employee_no)
    if emp_candidates:
        if person_cache is not None:
            for cand in emp_candidates:
                if cand in person_cache and person_cache[cand] is not None:
                    return person_cache[cand]
            if all(cand in person_cache for cand in emp_candidates):
                person = None
            else:
                matches = list((await db.execute(
                    select(Person).where(Person.employee_no.in_(emp_candidates))
                )).scalars().all())
                by_no = {p.employee_no: p for p in matches}
                person = next((by_no[c] for c in emp_candidates if c in by_no), None)
                for cand in emp_candidates:
                    person_cache[cand] = person
                if person is not None:
                    person_cache[person.employee_no] = person
                if person is not None:
                    return person
        else:
            matches = list((await db.execute(
                select(Person).where(Person.employee_no.in_(emp_candidates))
            )).scalars().all())
            by_no = {p.employee_no: p for p in matches}
            person = next((by_no[c] for c in emp_candidates if c in by_no), None)
            if person is not None:
                return person

    card_candidates = _candidate_card_nos(card_no)
    if card_candidates:
        card_row = (await db.execute(
            select(PersonCard).where(PersonCard.card_no.in_(card_candidates))
        )).scalars().first()
        if card_row is not None:
            person = await db.get(Person, card_row.person_id)
            if person is not None:
                if person_cache is not None:
                    for cand in _candidate_employee_nos(person.employee_no):
                        person_cache[cand] = person
                return person
    return None


async def load_person_lookup_index(
    db: AsyncSession,
) -> tuple[dict[str, PersonRef], dict[str, PersonRef]]:
    """Preload lightweight (person_by_emp, person_by_card) dicts in 2 fast queries (no ORM retention)."""
    person_rows = (await db.execute(
        select(Person.id, Person.employee_no, Person.full_name)
    )).all()
    card_rows = (await db.execute(
        select(PersonCard.person_id, PersonCard.card_no).order_by(PersonCard.id.asc())
    )).all()

    first_card_by_pid: dict[int, str] = {}
    cards_by_pid: dict[int, list[str]] = defaultdict(list)
    for pid, cno in card_rows:
        norm_c = normalize_event_card_no(cno)
        if not norm_c:
            continue
        first_card_by_pid.setdefault(int(pid), norm_c)
        cards_by_pid[int(pid)].append(norm_c)

    person_by_emp: dict[str, PersonRef] = {}
    person_by_card: dict[str, PersonRef] = {}
    for pid, emp_no, full_name in person_rows:
        norm_emp = normalize_event_employee_no(emp_no)
        if not norm_emp:
            continue
        ref = PersonRef(
            employee_no=emp_no.strip(),
            full_name=(full_name or "").strip(),
            primary_card_no=first_card_by_pid.get(int(pid)),
        )
        for cand in _candidate_employee_nos(ref.employee_no):
            person_by_emp.setdefault(cand, ref)
        for cno in cards_by_pid.get(int(pid), ()):
            for cand in _candidate_card_nos(cno):
                person_by_card.setdefault(cand, ref)
    return person_by_emp, person_by_card


async def resolve_and_validate_event_person(
    db: AsyncSession | None,
    item: dict,
    *,
    person_by_emp: dict[str, PersonRef] | None = None,
    person_by_card: dict[str, PersonRef] | None = None,
    person_cache: dict[str, Person | None] | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Normalize and resolve (employee_no, person_name, card_no) for a raw device event.

    Returns (None, None, card_no) when the event does NOT belong to a Person (must be skipped).
    """
    raw_emp = item.get("employeeNoString")
    if raw_emp in (None, ""):
        raw_emp = item.get("employeeNo")
    employee_no = normalize_event_employee_no(raw_emp)
    card_no = normalize_event_card_no(item.get("cardNo"))
    raw_name = str(item.get("name") or item.get("personName") or "").strip() or None

    if employee_no is None and card_no is None:
        return None, None, None

    matched_ref: PersonRef | None = None
    if person_by_emp is not None or person_by_card is not None:
        if employee_no is not None and person_by_emp is not None:
            for cand in _candidate_employee_nos(employee_no):
                if cand in person_by_emp:
                    matched_ref = person_by_emp[cand]
                    break
        if matched_ref is None and card_no is not None and person_by_card is not None:
            for cand in _candidate_card_nos(card_no):
                if cand in person_by_card:
                    matched_ref = person_by_card[cand]
                    break
    elif db is not None:
        person = await _find_person_for_event(db, employee_no, card_no, person_cache=person_cache)
        if person is not None:
            primary_card = None
            try:
                if person.cards:
                    primary_card = normalize_event_card_no(person.cards[0].card_no)
            except Exception:
                primary_card = None
            matched_ref = PersonRef(
                employee_no=person.employee_no,
                full_name=(person.full_name or "").strip(),
                primary_card_no=primary_card,
            )

    person_name: str | None = None
    if matched_ref is not None:
        employee_no = matched_ref.employee_no
        person_name = matched_ref.full_name or raw_name
        if not card_no and matched_ref.primary_card_no:
            card_no = matched_ref.primary_card_no
    else:
        person_name = raw_name

    # Strict Person-only gate: drop any event with no resolved employee_no
    if not employee_no:
        return None, None, card_no

    return employee_no, person_name, card_no


async def enrich_events_with_persons(
    db: AsyncSession,
    events: list[AccessEvent],
) -> dict[int, tuple[str | None, str | None]]:
    """Batch-resolve missing person_name / canonical employee_no for events at read time."""
    if not events:
        return {}
    need_events = [
        ev for ev in events
        if (not (ev.person_name or "").strip())
        or (not (ev.employee_no or "").strip() and bool((ev.card_no or "").strip()))
    ]
    if not need_events:
        return {}

    emp_keys: set[str] = set()
    card_keys: set[str] = set()
    for ev in need_events:
        for cand in _candidate_employee_nos(ev.employee_no):
            emp_keys.add(cand)
        for cand in _candidate_card_nos(ev.card_no):
            card_keys.add(cand)

    person_by_emp: dict[str, tuple[str, str]] = {}
    if emp_keys:
        emp_list = list(emp_keys)
        for i in range(0, len(emp_list), _SQLITE_IN_CHUNK):
            chunk = emp_list[i : i + _SQLITE_IN_CHUNK]
            rows = (await db.execute(
                select(Person.employee_no, Person.full_name).where(Person.employee_no.in_(chunk))
            )).all()
            for emp_no_db, full_name in rows:
                for cand in _candidate_employee_nos(emp_no_db):
                    person_by_emp.setdefault(cand, (emp_no_db, full_name))

    person_by_card: dict[str, tuple[str, str]] = {}
    if card_keys:
        card_list = list(card_keys)
        for i in range(0, len(card_list), _SQLITE_IN_CHUNK):
            chunk = card_list[i : i + _SQLITE_IN_CHUNK]
            rows = (await db.execute(
                select(PersonCard.card_no, Person.employee_no, Person.full_name)
                .join(Person, Person.id == PersonCard.person_id)
                .where(PersonCard.card_no.in_(chunk))
            )).all()
            for cno_db, emp_no_db, full_name in rows:
                for cand in _candidate_card_nos(cno_db):
                    person_by_card.setdefault(cand, (emp_no_db, full_name))

    resolved: dict[int, tuple[str | None, str | None]] = {}
    for ev in need_events:
        match: tuple[str, str] | None = None
        for cand in _candidate_employee_nos(ev.employee_no):
            if cand in person_by_emp:
                match = person_by_emp[cand]
                break
        if match is None:
            for cand in _candidate_card_nos(ev.card_no):
                if cand in person_by_card:
                    match = person_by_card[cand]
                    break
        if match is not None:
            resolved_emp, resolved_name = match
            resolved[ev.id] = (
                resolved_emp or ev.employee_no,
                (ev.person_name or "").strip() or resolved_name,
            )
    return resolved


def _parse_int_or_none(val: object) -> int | None:
    if val in (None, ""):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _build_event_id(
    device: Device | None,
    item: dict,
    *,
    ts: datetime,
    major: int | None,
    minor: int | None,
    employee_no: str | None,
    card_no: str | None,
    door_no: int | None,
    source_ip: str | None = None,
) -> str:
    serial_no = item.get("serialNo")
    prefix = f"dev{device.id}" if device is not None else f"push:{(source_ip or item.get('ipAddress') or 'unknown')}"
    if serial_no is not None and str(serial_no).strip() != "":
        return f"{prefix}:{str(serial_no).strip()}"
    canonical = {
        "prefix": prefix,
        "time": ts.isoformat(timespec="seconds"),
        "major": major,
        "minor": minor,
        "employee_no": employee_no,
        "card_no": card_no,
        "door_no": door_no,
    }
    digest = hashlib.sha1(
        json.dumps(canonical, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:20]
    return f"{prefix}:h{digest}"


def _build_event_row_dict(
    device: Device | None,
    item: dict,
    *,
    event_id: str,
    ts: datetime,
    major: int | None,
    minor: int | None,
    employee_no: str,
    person_name: str | None,
    card_no: str | None,
    door_no: int | None,
    now_utc: datetime,
    source_ip: str | None = None,
) -> dict:
    verify_mode = item.get("currentVerifyMode") or item.get("verifyMode")
    if verify_mode is not None:
        verify_mode = str(verify_mode).strip() or None
    return {
        "event_id": event_id,
        "employee_id": 0,
        "event_type": event_kind(major, minor),
        "method": verify_mode,
        "timestamp": ts,
        "raw_payload": json.dumps(item, ensure_ascii=False),
        "device_id": device.id if device is not None else None,
        "device_name": device.name if device is not None else (source_ip or item.get("ipAddress") or "Hikvision Push"),
        "employee_no": employee_no,
        "person_name": person_name,
        "event_time": ts,
        "major": major,
        "minor": minor,
        "door_no": door_no,
        "card_no": card_no,
        "verify_mode": verify_mode,
        "event_label": label_for(major, minor),
        "sql_synced": False,
        "sql_synced_at": None,
        "sql_sync_error": None,
        "created_at": now_utc,
        "updated_at": now_utc,
    }


async def ingest_raw_event_record(
    db: AsyncSession,
    device: Device | None,
    item: dict,
    person_cache: dict[str, Person | None] | None = None,
    source_ip: str | None = None,
    person_index: tuple[dict[str, PersonRef], dict[str, PersonRef]] | None = None,
) -> AccessEvent | None:
    """Insert one raw device event with a valid Person, deduplicated by device+serialNo or canonical key.

    Returns the newly created AccessEvent, or None if no person / duplicate / invalid.
    """
    if not isinstance(item, dict):
        return None

    p_by_emp, p_by_card = person_index if person_index is not None else (None, None)
    employee_no, person_name, card_no = await resolve_and_validate_event_person(
        db,
        item,
        person_by_emp=p_by_emp,
        person_by_card=p_by_card,
        person_cache=person_cache,
    )
    if not employee_no:
        return None

    time_val = item.get("time") or item.get("eventTime") or item.get("dateTime")
    major = _parse_int_or_none(item.get("major") if item.get("major") is not None else item.get("majorEventType"))
    minor = _parse_int_or_none(item.get("minor") if item.get("minor") is not None else item.get("subEventType"))
    door_no = _parse_int_or_none(item.get("doorNo"))
    ts = parse_event_time(time_val)

    event_id = _build_event_id(
        device,
        item,
        ts=ts,
        major=major,
        minor=minor,
        employee_no=employee_no,
        card_no=card_no,
        door_no=door_no,
        source_ip=source_ip,
    )

    existing = await db.execute(select(AccessEvent.id).where(AccessEvent.event_id == event_id))
    if existing.scalar_one_or_none() is not None:
        return None

    verify_mode = item.get("currentVerifyMode") or item.get("verifyMode")
    if verify_mode is not None:
        verify_mode = str(verify_mode).strip() or None

    event = AccessEvent(
        event_id=event_id,
        employee_id=0,
        event_type=event_kind(major, minor),
        method=verify_mode,
        timestamp=ts,
        raw_payload=json.dumps(item, ensure_ascii=False),
        device_id=device.id if device is not None else None,
        device_name=device.name if device is not None else (source_ip or item.get("ipAddress") or "Hikvision Push"),
        employee_no=employee_no,
        person_name=person_name,
        event_time=ts,
        major=major,
        minor=minor,
        door_no=door_no,
        card_no=card_no,
        verify_mode=verify_mode,
        event_label=label_for(major, minor),
        sql_synced=False,
    )
    try:
        async with db.begin_nested():
            db.add(event)
            await db.flush()
        from app.services import sql_server_service
        sql_server_service.record_ingested_event(1)
        return event
    except IntegrityError:
        return None
    except Exception as e:
        logger.warning("Ingest event %s failed: %s", event_id, e)
        return None


async def ingest_raw_event(db: AsyncSession, device: Device, item: dict,
                           person_cache: dict[str, Person | None] | None = None) -> bool:
    """Insert one raw device event with a valid Person, deduplicated by device+serialNo. Returns True if new."""
    ev = await ingest_raw_event_record(db, device, item, person_cache=person_cache)
    return ev is not None


async def ingest_raw_events_batch(
    db: AsyncSession,
    device: Device | None,
    raw_events: list[dict],
    *,
    source_ip: str | None = None,
    person_index: tuple[dict[str, PersonRef], dict[str, PersonRef]] | None = None,
) -> dict[str, int]:
    """Batch-filter (Person-only), deduplicate, and chunk-insert raw events with conflict safety.

    Immune to SQLite bind-variable limits (chunks .in_() at 300 and INSERT at 40 rows)
    and concurrent UNIQUE(event_id) collisions (uses ON CONFLICT DO NOTHING).
    """
    total_raw = len(raw_events)
    if not raw_events:
        return {
            "fetched": 0,
            "synced": 0,
            "skipped": 0,
            "skipped_no_person": 0,
            "skipped_duplicates": 0,
        }

    if person_index is None:
        person_index = await load_person_lookup_index(db)
    p_by_emp, p_by_card = person_index

    now_utc = datetime.now(timezone.utc)
    skipped_no_person = 0
    skipped_duplicates = 0
    seen_ids: set[str] = set()
    candidates: list[dict] = []

    for item in raw_events:
        if not isinstance(item, dict):
            skipped_no_person += 1
            continue
        employee_no, person_name, card_no = await resolve_and_validate_event_person(
            None,
            item,
            person_by_emp=p_by_emp,
            person_by_card=p_by_card,
        )
        if not employee_no:
            skipped_no_person += 1
            continue

        time_val = item.get("time") or item.get("eventTime") or item.get("dateTime")
        major = _parse_int_or_none(item.get("major") if item.get("major") is not None else item.get("majorEventType"))
        minor = _parse_int_or_none(item.get("minor") if item.get("minor") is not None else item.get("subEventType"))
        door_no = _parse_int_or_none(item.get("doorNo"))
        ts = parse_event_time(time_val)

        event_id = _build_event_id(
            device,
            item,
            ts=ts,
            major=major,
            minor=minor,
            employee_no=employee_no,
            card_no=card_no,
            door_no=door_no,
            source_ip=source_ip,
        )
        if event_id in seen_ids:
            skipped_duplicates += 1
            continue
        seen_ids.add(event_id)
        candidates.append(
            _build_event_row_dict(
                device,
                item,
                event_id=event_id,
                ts=ts,
                major=major,
                minor=minor,
                employee_no=employee_no,
                person_name=person_name,
                card_no=card_no,
                door_no=door_no,
                now_utc=now_utc,
                source_ip=source_ip,
            )
        )

    if not candidates:
        return {
            "fetched": total_raw,
            "synced": 0,
            "skipped": skipped_no_person + skipped_duplicates,
            "skipped_no_person": skipped_no_person,
            "skipped_duplicates": skipped_duplicates,
        }

    # Chunked existence check to stay strictly under SQLite variable limits
    candidate_ids = [row["event_id"] for row in candidates]
    existing_ids: set[str] = set()
    for i in range(0, len(candidate_ids), _SQLITE_IN_CHUNK):
        chunk = candidate_ids[i : i + _SQLITE_IN_CHUNK]
        rows = (await db.execute(
            select(AccessEvent.event_id).where(AccessEvent.event_id.in_(chunk))
        )).scalars().all()
        existing_ids.update(rows)

    to_insert: list[dict] = []
    for row in candidates:
        if row["event_id"] in existing_ids:
            skipped_duplicates += 1
        else:
            to_insert.append(row)

    synced = 0
    if to_insert:
        dialect_name = ""
        try:
            conn = await db.connection()
            dialect_name = conn.dialect.name
        except Exception:
            dialect_name = "sqlite"

        for i in range(0, len(to_insert), _INSERT_BATCH_SIZE):
            chunk = to_insert[i : i + _INSERT_BATCH_SIZE]
            if dialect_name == "sqlite":
                stmt = (
                    sqlite_insert(AccessEvent)
                    .values(chunk)
                    .on_conflict_do_nothing(index_elements=["event_id"])
                )
                res = await db.execute(stmt)
                inserted = int(res.rowcount) if (res.rowcount is not None and res.rowcount >= 0) else len(chunk)
                synced += inserted
                skipped_duplicates += max(0, len(chunk) - inserted)
            elif dialect_name == "postgresql":
                stmt = (
                    pg_insert(AccessEvent)
                    .values(chunk)
                    .on_conflict_do_nothing(index_elements=["event_id"])
                )
                res = await db.execute(stmt)
                inserted = int(res.rowcount) if (res.rowcount is not None and res.rowcount >= 0) else len(chunk)
                synced += inserted
                skipped_duplicates += max(0, len(chunk) - inserted)
            else:
                for row_dict in chunk:
                    try:
                        async with db.begin_nested():
                            db.add(AccessEvent(**row_dict))
                            await db.flush()
                        synced += 1
                    except IntegrityError:
                        skipped_duplicates += 1

    if synced > 0:
        try:
            from app.services import sql_server_service
            sql_server_service.record_ingested_event(synced)
        except Exception:
            pass

    return {
        "fetched": total_raw,
        "synced": synced,
        "skipped": skipped_no_person + skipped_duplicates,
        "skipped_no_person": skipped_no_person,
        "skipped_duplicates": skipped_duplicates,
    }


async def fetch_manual_window(adapter, start, end, timeout=SYNC_DEVICE_TIMEOUT_SECONDS):
    """Read inclusive AC seconds. Keep polling and its watermarks independent."""
    if not timedelta(0) < end - start <= timedelta(hours=744):
        raise ValueError("Invalid manual sync interval")
    cursor = start.replace(microsecond=0)
    end = end.replace(microsecond=0)
    result = []
    while cursor <= end:
        stop = min(end, cursor + timedelta(days=1) - timedelta(seconds=1))
        if stop + timedelta(seconds=1) == end:
            stop = end
        while True:
            try:
                page = await asyncio.wait_for(
                    adapter.fetch_events_raw(start_time=cursor, end_time=stop),
                    timeout=timeout,
                )
            except asyncio.TimeoutError as exc:
                # Split a dense day once it exceeds the per-search timeout.
                if stop - cursor < timedelta(hours=1) or timeout < SYNC_DEVICE_TIMEOUT_SECONDS:
                    raise RuntimeError(f"AC timeout at {cursor.isoformat()} after {timeout}s") from exc
                stop = cursor + timedelta(seconds=int((stop - cursor).total_seconds()) // 2)
                continue
            if getattr(adapter, "auth_failed", False) or getattr(adapter, "last_error", None):
                return []
            # The adapter caps one search at 5000. Retry a smaller interval
            # without accepting the truncated prefix or advancing the cursor.
            if not getattr(adapter, "events_truncated", len(page) >= 5000):
                break
            if stop == cursor:
                raise ValueError("AC limit reached within one second")
            stop = cursor + timedelta(seconds=int((stop - cursor).total_seconds()) // 2)
        result.extend(page)
        cursor = stop + timedelta(seconds=1)
    return result


async def sync_device_events(db: AsyncSession, device: Device, hours: float = 24,
                             start_time: datetime | None = None,
                             end_time: datetime | None = None,
                             log_when_empty: bool = True,
                             prefetched_raw_events: list[dict] | None = None,
                             prefetched_error: str | None = None,
                             prefetched_auth_failed: bool = False,
                             prefetched_raw_401_body: str | None = None,
                             person_index: tuple[dict[str, PersonRef], dict[str, PersonRef]] | None = None) -> dict:
    from app.services.device_service import adapter_for_device, mark_device_auth_error
    from app.services.factory_catalog import AUTH_ERROR_MESSAGE

    if (getattr(device, "status", None) or "").lower() == "auth_error":
        return {
            "device_id": device.id,
            "device_name": device.name,
            "status": "SKIPPED_AUTH_ERROR",
            "fetched": 0,
            "synced": 0,
            "skipped": 0,
            "skipped_no_person": 0,
            "skipped_duplicates": 0,
            "error": device.last_error or AUTH_ERROR_MESSAGE,
        }

    if end_time is None:
        end_time = datetime.now(timezone.utc)
    if start_time is None:
        start_time = end_time - timedelta(hours=hours)
    synced = 0
    skipped = 0
    skipped_no_person = 0
    skipped_duplicates = 0
    error: str | None = None
    total_raw = 0
    adapter = None
    try:
        if prefetched_raw_events is not None or prefetched_error is not None or prefetched_auth_failed:
            raw_events = list(prefetched_raw_events or [])
            auth_failed = bool(prefetched_auth_failed)
            fetch_error = prefetched_error
        else:
            adapter = adapter_for_device(device)
            raw_events = await fetch_manual_window(adapter, start_time, end_time)
            auth_failed = bool(getattr(adapter, "auth_failed", False))
            fetch_error = getattr(adapter, "last_error", None)

        if auth_failed:
            raw_401 = prefetched_raw_401_body or (getattr(adapter, "last_401_body", "") if adapter is not None else "")
            if not raw_401 and fetch_error and ("<" in str(fetch_error) or "{" in str(fetch_error)):
                raw_401 = str(fetch_error)
            mark_device_auth_error(device, raw_401_body=raw_401 or None)
            error = device.last_error
        else:
            batch_res = await ingest_raw_events_batch(
                db,
                device,
                raw_events,
                person_index=person_index,
            )
            total_raw = batch_res["fetched"]
            synced = batch_res["synced"]
            skipped = batch_res["skipped"]
            skipped_no_person = batch_res["skipped_no_person"]
            skipped_duplicates = batch_res["skipped_duplicates"]
            if fetch_error:
                error = str(fetch_error)
    except Exception as e:
        if adapter is not None and getattr(adapter, "auth_failed", False):
            mark_device_auth_error(device, raw_401_body=getattr(adapter, "last_401_body", ""))
            error = device.last_error
        else:
            error = str(e)
        logger.warning("Sync events %s error: %s", device.name, e)
    status = "FAILED" if error else ("COMPLETED" if synced or not skipped else "NO_NEW")
    if log_when_empty or synced > 0 or error:
        log_entry = DeviceSyncLog(
            device_id=device.id,
            device_name=device.name,
            status=status,
            events_synced=synced,
            events_skipped=skipped,
            error_message=error,
            synced_at=datetime.now(timezone.utc),
        )
        db.add(log_entry)
        await db.flush()
    return {
        "device_id": device.id,
        "device_name": device.name,
        "status": status,
        "fetched": total_raw,
        "synced": synced,
        "skipped": skipped,
        "skipped_no_person": skipped_no_person,
        "skipped_duplicates": skipped_duplicates,
        "error": error,
    }


async def load_sync_devices(
    db: AsyncSession,
    *,
    device_ids: list[int] | None = None,
    active_only: bool = True,
) -> list[Device]:
    """Phase 1 (read-only): Load target devices without starting a DB write transaction."""
    query = select(Device).order_by(Device.name)
    if device_ids:
        query = query.where(Device.id.in_(device_ids))
    elif active_only:
        query = query.where(Device.is_active.is_(True))
    return list((await db.execute(query)).scalars().all())


async def fetch_devices_events_concurrent(
    devices: list[Device],
    *,
    start_time: datetime,
    end_time: datetime,
    concurrency: int = SYNC_CONCURRENCY,
    per_device_timeout: float = SYNC_DEVICE_TIMEOUT_SECONDS,
    skip_busy_applying: bool = True,
) -> list[dict]:
    """Phase 2 (zero DB I/O): Concurrently fetch raw AcsEvent lists from devices."""
    from app.services import access_group_service
    from app.services.device_service import adapter_for_device
    from app.services.factory_catalog import AUTH_ERROR_MESSAGE

    if not devices:
        return []

    sem = asyncio.Semaphore(max(1, int(concurrency or SYNC_CONCURRENCY)))
    host_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    async def _fetch_one(device: Device) -> dict:
        if (getattr(device, "status", None) or "").lower() == "auth_error":
            return {
                "device": device,
                "start": start_time,
                "end": end_time,
                "raw_events": [],
                "auth_failed": False,
                "error": device.last_error or AUTH_ERROR_MESSAGE,
                "skipped_auth_error": True,
                "skipped_busy": False,
            }
        if skip_busy_applying and access_group_service.is_device_busy_applying(device):
            return {
                "device": device,
                "start": start_time,
                "end": end_time,
                "raw_events": [],
                "auth_failed": False,
                "error": None,
                "skipped_auth_error": False,
                "skipped_busy": True,
            }

        host_key = (getattr(device, "host", None) or f"dev-{device.id}").strip()
        async with host_locks[host_key]:
            async with sem:
                if skip_busy_applying and access_group_service.is_device_busy_applying(device):
                    return {
                        "device": device,
                        "start": start_time,
                        "end": end_time,
                        "raw_events": [],
                        "auth_failed": False,
                        "error": None,
                        "skipped_auth_error": False,
                        "skipped_busy": True,
                    }
                adapter = None
                try:
                    adapter = adapter_for_device(device)
                    raw_events = await fetch_manual_window(
                        adapter, start_time, end_time, per_device_timeout,
                    )
                    return {
                        "device": device,
                        "start": start_time,
                        "end": end_time,
                        "raw_events": list(raw_events or []),
                        "auth_failed": bool(getattr(adapter, "auth_failed", False)),
                        "error": getattr(adapter, "last_error", None),
                        "skipped_auth_error": False,
                        "skipped_busy": False,
                    }
                except asyncio.TimeoutError:
                    return {
                        "device": device,
                        "start": start_time,
                        "end": end_time,
                        "raw_events": [],
                        "auth_failed": bool(getattr(adapter, "auth_failed", False)) if adapter is not None else False,
                        "error": f"Timeout after {int(per_device_timeout)}s",
                        "skipped_auth_error": False,
                        "skipped_busy": False,
                    }
                except Exception as e:
                    return {
                        "device": device,
                        "start": start_time,
                        "end": end_time,
                        "raw_events": [],
                        "auth_failed": bool(getattr(adapter, "auth_failed", False)) if adapter is not None else False,
                        "error": f"{type(e).__name__}: {e}" if str(e) else type(e).__name__,
                        "skipped_auth_error": False,
                        "skipped_busy": False,
                    }

    return list(await asyncio.gather(*(_fetch_one(d) for d in devices)))


async def persist_fetched_device_events(
    db: AsyncSession,
    fetched_items: list[dict],
    *,
    log_when_empty: bool = True,
) -> list[dict]:
    """Phase 3 (short DB write): Persist prefetched device event batches with shared Person index."""
    if not fetched_items:
        return []

    person_index = await load_person_lookup_index(db)
    results: list[dict] = []
    for item in fetched_items:
        device: Device = item["device"]
        if item.get("skipped_busy"):
            results.append({
                "device_id": device.id,
                "device_name": device.name,
                "status": "SKIPPED_BUSY",
                "fetched": 0,
                "synced": 0,
                "skipped": 0,
                "skipped_no_person": 0,
                "skipped_duplicates": 0,
                "error": None,
            })
            continue
        try:
            async with db.begin_nested():
                res = await sync_device_events(
                    db,
                    device,
                    start_time=item.get("start"),
                    end_time=item.get("end"),
                    log_when_empty=log_when_empty,
                    prefetched_raw_events=item.get("raw_events"),
                    prefetched_error=item.get("error"),
                    prefetched_auth_failed=bool(item.get("auth_failed", False)),
                    person_index=person_index,
                )
        except Exception as e:
            logger.warning("Persist events for %s failed: %s", device.name, e)
            res = {
                "device_id": device.id,
                "device_name": device.name,
                "status": "FAILED",
                "fetched": len(item.get("raw_events") or []),
                "synced": 0,
                "skipped": 0,
                "skipped_no_person": 0,
                "skipped_duplicates": 0,
                "error": str(e),
            }
        results.append(res)
    return results


async def sync_all_events(
    db: AsyncSession,
    hours: float = 24,
    device_ids: list[int] | None = None,
    active_only: bool = True,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    concurrency: int = SYNC_CONCURRENCY,
    per_device_timeout: float = SYNC_DEVICE_TIMEOUT_SECONDS,
) -> list[dict]:
    """Two-phase concurrent event sync across devices (zero DB write lock during network I/O)."""
    devices = await load_sync_devices(db, device_ids=device_ids, active_only=active_only)
    if not devices:
        return []

    end = ensure_aware_utc(end_time) if end_time is not None else (datetime.now(timezone.utc) + timedelta(minutes=5))
    start = ensure_aware_utc(start_time) if start_time is not None else (end - timedelta(hours=hours))

    fetched_items = await fetch_devices_events_concurrent(
        devices,
        start_time=start,
        end_time=end,
        concurrency=concurrency,
        per_device_timeout=per_device_timeout,
    )
    async with get_event_write_lock():
        return await persist_fetched_device_events(db, fetched_items, log_when_empty=True)


def _apply_filters(query, device_id=None, employee_no=None, q=None, start=None, end=None,
                   result=None):
    if device_id:
        query = query.where(AccessEvent.device_id == device_id)
    if employee_no:
        query = query.where(AccessEvent.employee_no == employee_no)
    if q:
        like = f"%{q.strip()}%"
        query = query.where(or_(
            AccessEvent.employee_no.ilike(like),
            AccessEvent.person_name.ilike(like),
            AccessEvent.event_label.ilike(like),
            AccessEvent.card_no.ilike(like),
        ))
    if result == "granted":
        query = query.where(AccessEvent.event_type == "ACCESS_GRANTED")
    elif result == "denied":
        query = query.where(AccessEvent.event_type == "ACCESS_DENIED")
    elif result == "other":
        query = query.where(AccessEvent.event_type.notin_(["ACCESS_GRANTED", "ACCESS_DENIED"]))
    if start:
        query = query.where(AccessEvent.timestamp >= start)
    if end:
        query = query.where(AccessEvent.timestamp <= end)
    return query


async def list_events(db: AsyncSession, device_id: int | None = None,
                      employee_no: str | None = None, q: str | None = None,
                      start: datetime | None = None, end: datetime | None = None,
                      result: str | None = None, page: int = 1, per_page: int = 50) -> dict:
    page = max(1, int(page or 1))
    per_page = max(1, min(int(per_page or 50), 200))
    base = select(AccessEvent)
    base = _apply_filters(base, device_id, employee_no, q, start, end, result)
    count_query = select(func.count()).select_from(base.subquery())
    total = (await db.execute(count_query)).scalar() or 0
    rows_query = base.order_by(AccessEvent.timestamp.desc(), AccessEvent.id.desc())
    rows_query = rows_query.offset((page - 1) * per_page).limit(per_page)
    rows = list((await db.execute(rows_query)).scalars().all())
    return {"items": rows, "total": total, "page": page, "per_page": per_page,
            "pages": max(1, (total + per_page - 1) // per_page)}


async def get_today_event_count(db: AsyncSession) -> int:
    now_local = datetime.now(timezone.utc)
    # Today in configured timezone
    from zoneinfo import ZoneInfo
    local_now = now_local.astimezone(ZoneInfo(settings.timezone))
    start_local = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
    start_utc = ensure_aware_utc(start_local)
    result = await db.execute(
        select(func.count(AccessEvent.id)).where(AccessEvent.timestamp >= start_utc)
    )
    return result.scalar() or 0


async def get_recent_events(db: AsyncSession, limit: int = 10) -> list[AccessEvent]:
    result = await db.execute(
        select(AccessEvent).order_by(AccessEvent.timestamp.desc(), AccessEvent.id.desc()).limit(limit)
    )
    return list(result.scalars().all())


def event_to_dict(
    ev: AccessEvent,
    door_label: str | None = None,
    *,
    employee_no: str | None = None,
    person_name: str | None = None,
) -> dict:
    ts = ev.timestamp
    has_codes = ev.major is not None and ev.minor is not None
    effective_type = event_kind(ev.major, ev.minor) if has_codes else ev.event_type
    effective_label = label_for(ev.major, ev.minor) if has_codes else ev.event_label
    return {
        "id": ev.id,
        "event_id": ev.event_id,
        "device_id": ev.device_id,
        "device_name": ev.device_name,
        "employee_no": employee_no if employee_no is not None else ev.employee_no,
        "person_name": person_name if person_name is not None else ev.person_name,
        "event_time": to_local(ts, settings.timezone).strftime("%Y-%m-%d %H:%M:%S") if ts else "",
        "event_time_iso": ts.isoformat() if ts else "",
        "major": ev.major,
        "minor": ev.minor,
        "door_no": ev.door_no,
        "door_label": door_label or (f"Cửa {ev.door_no}" if ev.door_no is not None else ""),
        "card_no": ev.card_no,
        "verify_mode": ev.verify_mode,
        "event_type": effective_type,
        "event_label": effective_label,
        "sql_synced": bool(ev.sql_synced),
        "sql_synced_at": ev.sql_synced_at.isoformat() if ev.sql_synced_at else None,
        "sql_sync_error": ev.sql_sync_error,
    }


async def export_events_csv(db: AsyncSession, **filters) -> str:
    query = _apply_filters(select(AccessEvent), **{k: filters.get(k) for k in (
        "device_id", "employee_no", "q", "start", "end", "result")})
    query = query.order_by(AccessEvent.timestamp.desc(), AccessEvent.id.desc()).limit(10000)
    rows = list((await db.execute(query)).scalars().all())
    enriched = await enrich_events_with_persons(db, rows)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["Thời gian", "Thiết bị", "Mã NV", "Họ tên", "Thẻ", "Cửa",
                     "Major", "Minor", "Kết quả", "Mô tả", "Xác thực"])
    for ev in rows:
        emp_override, name_override = enriched.get(ev.id, (None, None))
        d = event_to_dict(ev, employee_no=emp_override, person_name=name_override)
        writer.writerow([d["event_time"], d["device_name"] or "", d["employee_no"] or "",
                         d["person_name"] or "", d["card_no"] or "",
                         d["door_no"] if d["door_no"] is not None else "",
                         d["major"] if d["major"] is not None else "",
                         d["minor"] if d["minor"] is not None else "",
                         d["event_type"], d["event_label"] or "", d["verify_mode"] or ""])
    return out.getvalue()

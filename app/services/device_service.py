import asyncio
import logging
import re
import time
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.device_connection_manager import (
    PRIORITY_BACKGROUND,
    device_connection_manager,
)
from app.adapters.hikvision_adapter import (
    HikvisionAdapter,
    format_hikvision_auth_error,
    parse_hikvision_auth_error_detail,
)
from app.core.config import settings
from app.core.security import decrypt_secret, encrypt_secret
from app.models.device import Device
from app.models.device_sync_log import DeviceSyncLog
from app.services.factory_catalog import (
    AREA_NAMES,
    AUTH_ERROR_MESSAGE,
    DEFAULT_DEVICES,
    DISMANTLED_HOSTS,
    dump_door_labels,
    format_door_label,
    parse_door_labels,
)

logger = logging.getLogger("hik-access")

# Health check & anti-flapping hysteresis settings (tuned for DS-K2604T uIP/0.9)
HEALTH_CHECK_CONCURRENCY = 6
HEALTH_PROBE_TIMEOUT_SECONDS = 10.0
HEALTH_FRESHNESS_SECONDS = 55.0
RECENT_ACTIVITY_GRACE_SECONDS = 90.0
OFFLINE_FAILURE_THRESHOLD = 3

# Door status short-TTL cache & single-flight coalescing
DOOR_STATUS_CACHE_TTL_SECONDS = 12.0
ALL_DOORS_MAX_CONCURRENCY = 6

_LAST_DOOR_STATUS_CACHE: dict[int, list[dict]] = {}
_DOOR_STATUS_TTL_CACHE: dict[tuple, tuple[float, dict]] = {}
_ALL_DOORS_TTL_CACHE: dict[tuple, tuple[float, dict]] = {}
_DEVICE_DOOR_INFLIGHT: dict[tuple[int, tuple], asyncio.Task] = {}
_ALL_DOORS_INFLIGHT: dict[tuple[int, tuple], asyncio.Task] = {}


def _door_cache_key(device: Device) -> tuple:
    return (
        int(device.id),
        (device.host or "").strip(),
        int(device.port or 80),
        (device.username or "").strip(),
        str(device.password or ""),
    )


def invalidate_door_status_cache(device_id: int | None = None) -> None:
    """Clear short-TTL door status cache (all or for a specific device)."""
    _ALL_DOORS_TTL_CACHE.clear()
    if device_id is None:
        _DOOR_STATUS_TTL_CACHE.clear()
    else:
        did = int(device_id)
        for k in [k for k in _DOOR_STATUS_TTL_CACHE if k[0] == did]:
            _DOOR_STATUS_TTL_CACHE.pop(k, None)


def _effective_status(device: Device) -> str:
    st = (getattr(device, "status", None) or "").strip().lower()
    if st == "auth_error":
        return "auth_error"
    if device.is_online or st == "online":
        return "online"
    return "offline"


def _is_persisted_lockout_ready(device: Device, now_utc: datetime) -> bool:
    """Return True when a previously-online device saved with hardware lockStatus=lock has waited
    past its recorded unlockTime even across a server restart (when in-RAM cooldown was lost).

    Strictly requires:
    - device.last_seen is not None (credentials were previously verified online)
    - device.last_error explicitly mentions `lockStatus=lock`
    - device.updated_at is at least (unlock_seconds + 15s) in the past
    Unverified/wrong passwords NEVER match this guard.
    """
    if device.last_seen is None:
        return False
    err_txt = device.last_error or ""
    if "lockstatus=lock" not in err_txt.lower():
        return False
    ref_ts = device.updated_at
    if ref_ts is None:
        return False
    if ref_ts.tzinfo is None:
        ref_ts = ref_ts.replace(tzinfo=timezone.utc)
    m = re.search(r"/\s*(\d+)s\b", err_txt)
    unlock_s = int(m.group(1)) if m else 1800
    wait_s = max(60, min(unlock_s + 15, 2100))
    return (now_utc - ref_ts).total_seconds() >= wait_s


def mark_device_auth_error(
    device: Device,
    message: str | None = None,
    *,
    raw_401_body: str | bytes | None = None,
) -> None:
    """Trip the 401 circuit breaker on a Device ORM instance.

    - Parses Hikvision XML/JSON 401 details (lockStatus, retryLoginTime, unlockTime, subStatusCode)
      into device.last_error so the UI immediately explains whether the password was rejected or the
      hardware account is temporarily locked.
    - Arms a long safe self-healing cooldown (6m -> 10m -> 15m, or explicit hardware unlockTime+15s,
      single read-only probe) ONLY when this exact credential fingerprint previously authenticated
      HTTP 200 OK (or hardware explicitly reported lockStatus=lock on a previously-online device);
      unverified wrong passwords stay permanently paused until edited or manually re-tested.
    """
    detail = parse_hikvision_auth_error_detail(raw_401_body)
    allow_persisted_lock = bool(detail.get("is_locked") and device.last_seen is not None)
    verified, cooldown = device_connection_manager.record_auth_failure(
        device.host or "",
        int(device.port or 80),
        device.username or "",
        decrypt_secret(device.password),
        bool(getattr(device, "use_https", False)),
        unlock_seconds=detail.get("unlock_time"),
        allow_persisted_lock_recovery=allow_persisted_lock,
    )
    if message:
        final_msg = message
    else:
        final_msg = format_hikvision_auth_error(
            raw_401_body,
            verified_before=verified,
            cooldown_seconds=cooldown,
            default_message=AUTH_ERROR_MESSAGE,
        )
    device.status = "auth_error"
    device.is_online = False
    device.last_error = final_msg[:500]


def _is_spare_door_label(entry: dict | None) -> bool:
    """Return True when a door label represents an unwired/spare channel."""
    if not entry:
        return True
    code = (entry.get("code") or "").strip()
    if code:
        return False
    name = (entry.get("name") or "").strip().lower()
    area = (entry.get("area") or "").strip().lower()
    return (not name) or name.startswith("dự phòng") or name.startswith("du phong") or area in ("dự phòng", "du phong")


async def seed_default_devices(db: AsyncSession) -> int:
    """Idempotently upsert configured site devices from the local catalog by host+port.

    - Inserts missing catalog devices with encrypted passwords, area_name and door_labels.
    - Enriches existing rows with area_name and door_labels if missing,
      without overwriting admin-edited credentials or live-probed door labels.
    - Deactivates dismantled hosts listed in the local catalog if present.
    """
    created = 0
    updated = 0
    for item in DEFAULT_DEVICES:
        result = await db.execute(
            select(Device).where(Device.host == item["host"], Device.port == item["port"])
        )
        existing = result.scalar_one_or_none()
        labels_json = dump_door_labels(item.get("door_labels"))
        if existing is not None:
            changed = False
            if not existing.area_name and item.get("area_name"):
                existing.area_name = item["area_name"]
                changed = True
            if not existing.door_labels and labels_json:
                existing.door_labels = labels_json
                changed = True
            if not existing.model and item.get("model"):
                existing.model = item["model"]
                changed = True
            if not existing.serial and item.get("serial"):
                existing.serial = item["serial"]
                changed = True
            if not existing.device_type and item.get("device_type"):
                existing.device_type = item["device_type"]
                changed = True
            if existing.door_count == 0 and int(item.get("door_count") or 0) > 0:
                existing.door_count = int(item["door_count"])
                changed = True
            # Normalize legacy status field if blank
            if not getattr(existing, "status", None):
                if existing.last_error and "401" in existing.last_error:
                    mark_device_auth_error(existing)
                else:
                    existing.status = "online" if existing.is_online else "offline"
                changed = True
            if changed:
                updated += 1
            continue
        device = Device(
            name=item["name"],
            host=item["host"],
            port=item["port"],
            username=item["username"],
            password=encrypt_secret(item.get("password") or ""),
            use_https=bool(item.get("use_https", False)),
            serial=item.get("serial"),
            model=item.get("model"),
            device_type=item.get("device_type"),
            area_name=item.get("area_name"),
            door_labels=labels_json,
            door_count=int(item.get("door_count") or 0),
            is_active=True,
            is_online=False,
            status="offline",
        )
        db.add(device)
        created += 1

    # Deactivate dismantled devices (never delete historical events)
    if DISMANTLED_HOSTS:
        stale_rows = list((await db.execute(
            select(Device).where(Device.host.in_(list(DISMANTLED_HOSTS)), Device.is_active.is_(True))
        )).scalars().all())
        for stale in stale_rows:
            stale.is_active = False
            stale.is_online = False
            stale.status = "offline"
            stale.last_error = "Thiết bị đã tháo dỡ (vô hiệu hóa)"
            updated += 1

    if created or updated:
        await db.flush()
        logger.info("Device seed: created=%d updated=%d", created, updated)
    return created


def serialize_device(device: Device) -> dict:
    """Public device representation (never includes password)."""
    labels = parse_door_labels(getattr(device, "door_labels", None))
    st = _effective_status(device)
    door_label_list: list[dict] = []
    max_ch = device.door_count if device.door_count > 0 else (1 if "1" in labels else 0)
    for n in range(1, max_ch + 1):
        entry = labels.get(str(n), {})
        door_label_list.append({
            "door_no": n,
            "code": entry.get("code", ""),
            "name": entry.get("name", ""),
            "room_no": entry.get("room_no", ""),
            "area": entry.get("area", ""),
            "isapi_door_name": entry.get("isapi_door_name", ""),
            "display": format_door_label(entry, n),
        })
    return {
        "id": device.id,
        "name": device.name,
        "host": device.host,
        "port": device.port,
        "username": device.username,
        "use_https": device.use_https,
        "serial": device.serial,
        "model": device.model,
        "firmware": device.firmware,
        "device_type": device.device_type,
        "area_name": getattr(device, "area_name", None) or "",
        "door_labels": labels,
        "door_label_list": door_label_list,
        "door_count": device.door_count,
        "is_active": device.is_active,
        "is_online": device.is_online and st != "auth_error",
        "status": st,
        "is_auth_error": st == "auth_error",
        "last_seen": device.last_seen.isoformat() if device.last_seen else None,
        "last_error": device.last_error,
        "supports_remote_door": device.supports_remote_door,
        "supports_face": device.supports_face,
        "has_password": bool(device.password),
        "created_at": device.created_at.isoformat() if device.created_at else None,
        "updated_at": device.updated_at.isoformat() if device.updated_at else None,
    }


def adapter_for_device(device: Device) -> HikvisionAdapter:
    return HikvisionAdapter(device)


async def get_devices(db: AsyncSession, active_only: bool = False,
                      area_name: str | None = None) -> list[Device]:
    query = select(Device).order_by(Device.area_name, Device.name)
    if active_only:
        query = query.where(Device.is_active.is_(True))
    if area_name:
        query = query.where(Device.area_name == area_name)
    result = await db.execute(query)
    return list(result.scalars().all())


async def get_device(db: AsyncSession, device_id: int) -> Device | None:
    return await db.get(Device, device_id)


async def create_device(db: AsyncSession, data: dict) -> Device:
    device = Device(
        name=(data.get("name") or "").strip(),
        host=(data.get("host") or "").strip(),
        port=int(data.get("port") or 80),
        username=(data.get("username") or "admin").strip(),
        password=encrypt_secret(data.get("password") or ""),
        use_https=bool(data.get("use_https", False)),
        serial=(data.get("serial") or "").strip() or None,
        model=(data.get("model") or "").strip() or None,
        firmware=(data.get("firmware") or "").strip() or None,
        device_type=(data.get("device_type") or "").strip() or None,
        area_name=(data.get("area_name") or "").strip() or None,
        door_labels=dump_door_labels(data.get("door_labels")) if "door_labels" in data else None,
        door_count=int(data.get("door_count") or 0),
        is_active=bool(data.get("is_active", True)),
        status="offline",
    )
    if not device.name or not device.host:
        raise ValueError("Tên và địa chỉ IP là bắt buộc")
    existing = await db.execute(
        select(Device).where(Device.host == device.host, Device.port == device.port)
    )
    if existing.scalar_one_or_none() is not None:
        raise ValueError("Thiết bị với IP và cổng này đã tồn tại")
    db.add(device)
    await db.flush()
    await db.refresh(device)
    return device


async def update_device(db: AsyncSession, device_id: int, data: dict) -> Device | None:
    device = await db.get(Device, device_id)
    if device is None:
        return None
    new_host = (data.get("host") or device.host).strip()
    new_port = int(data.get("port") or device.port)
    conflict = await db.execute(
        select(Device).where(Device.host == new_host, Device.port == new_port, Device.id != device_id)
    )
    if conflict.scalar_one_or_none() is not None:
        raise ValueError("Thiết bị với IP và cổng này đã tồn tại")
    creds_changed = False
    old_host, old_port, old_https = device.host, device.port, bool(device.use_https)
    if new_host != device.host or new_port != device.port:
        creds_changed = True
    device.name = (data.get("name") or device.name).strip()
    device.host = new_host
    device.port = new_port
    if data.get("username") is not None:
        new_user = (data.get("username") or "admin").strip()
        if new_user != device.username:
            creds_changed = True
        device.username = new_user
    if data.get("password") not in (None, ""):
        # Empty password on edit means keep existing password
        device.password = encrypt_secret(str(data["password"]))
        creds_changed = True
    if "use_https" in data:
        if bool(data.get("use_https")) != old_https:
            creds_changed = True
        device.use_https = bool(data.get("use_https"))
    for key in ("serial", "model", "firmware", "device_type", "area_name"):
        if key in data:
            setattr(device, key, (data.get(key) or "").strip() or None)
    if "door_labels" in data:
        device.door_labels = dump_door_labels(data.get("door_labels"))
    if "door_count" in data:
        try:
            device.door_count = max(0, int(data.get("door_count") or 0))
        except (TypeError, ValueError):
            pass
    if "is_active" in data:
        device.is_active = bool(data.get("is_active"))
    # Clear 401 circuit breaker & pooled HTTP/Digest state once ADMIN updates credentials/host
    if creds_changed:
        device_connection_manager.invalidate_device(old_host, old_port)
        device_connection_manager.invalidate_device(device.host, device.port)
        await device_connection_manager.close_endpoint_client(old_host, old_port, old_https)
        if _effective_status(device) == "auth_error":
            device.status = "offline"
            device.last_error = None
    invalidate_door_status_cache(device_id)
    await db.flush()
    await db.refresh(device)
    return device


async def delete_device(db: AsyncSession, device_id: int) -> bool:
    device = await db.get(Device, device_id)
    if device is None:
        return False
    host, port, use_https = device.host, device.port, bool(device.use_https)
    await db.delete(device)
    await db.flush()
    device_connection_manager.invalidate_device(host, port)
    await device_connection_manager.close_endpoint_client(host, port, use_https)
    invalidate_door_status_cache(device_id)
    return True


async def test_device_connection(device: Device, update: bool = True,
                                 db: AsyncSession | None = None) -> dict:
    """Probe one device (read-only: deviceInfo + capabilities) and persist status.

    Respects the 401 circuit breaker: on HTTP 401, stops immediately after 1 Digest attempt,
    marks status='auth_error', and does not issue further capability requests.
    """
    adapter = adapter_for_device(device)
    res: dict = {
        "device_id": device.id,
        "name": device.name,
        "host": device.host,
        "port": device.port,
        "online": False,
        "status": "offline",
        "auth_error": False,
        "message": "",
    }
    try:
        health = await adapter.get_health()
        if not health.get("online") and not (health.get("auth_error") or getattr(adapter, "auth_failed", False)):
            # Light 1-retry for transient MCU busy hiccups without delaying 401 circuit breaker
            await asyncio.sleep(0.3)
            health = await adapter.get_health()
        res["online"] = bool(health.get("online"))
        res["auth_error"] = bool(health.get("auth_error") or getattr(adapter, "auth_failed", False))
        res["message"] = health.get("message", "")
        if res["auth_error"]:
            res["online"] = False
            res["status"] = "auth_error"
            raw_401 = health.get("raw_401_body") or getattr(adapter, "last_401_body", "")
            mark_device_auth_error(device, raw_401_body=raw_401)
            res["message"] = device.last_error or AUTH_ERROR_MESSAGE
        elif res["online"]:
            res["status"] = "online"
            device_connection_manager.mark_authenticated(
                device.host, device.port, bool(device.use_https),
                username=device.username, password=decrypt_secret(device.password),
            )
            device_connection_manager.record_success(device.host, device.port, bool(device.use_https))
            if health.get("model"):
                device.model = health.get("model")
            if health.get("serial"):
                device.serial = health.get("serial")
            if health.get("firmware"):
                device.firmware = health.get("firmware")
            if health.get("device_type"):
                device.device_type = health.get("device_type")
            door_caps = await adapter.get_remote_door_capabilities()
            face_caps = await adapter.get_fdlib_capabilities()
            res["supports_remote_door"] = bool(door_caps.get("supported"))
            res["supports_face"] = bool(face_caps.get("supported"))
            res["door_count"] = int(door_caps.get("door_max") or 0) if door_caps.get("supported") else 0
            res["door_min"] = door_caps.get("door_min", 1)
            res["commands"] = door_caps.get("commands", [])
            res["fd_max_num"] = face_caps.get("fd_max_num")
            device.door_count = res["door_count"]
            device.supports_remote_door = res["supports_remote_door"]
            device.supports_face = res["supports_face"]
            info = await adapter.get_device_info()
            res["info"] = info.get("info", {})
    except Exception as e:
        res["online"] = False
        res["status"] = "offline"
        res["message"] = str(e)
    now = datetime.now(timezone.utc)
    if res["auth_error"]:
        if device.status != "auth_error":
            mark_device_auth_error(device, res["message"])
    elif res["online"]:
        device.status = "online"
        device.is_online = True
        device.last_error = None
        device.last_seen = now
    else:
        device.status = "offline"
        device.is_online = False
        device.last_error = (res["message"] or "Offline")[:500]
    if update and db is not None:
        db.add(device)
        await db.flush()
    return res


async def read_isapi_door_names(db: AsyncSession, device: Device) -> dict:
    """Read-only GET of ISAPI doorName for each door channel on a device and persist to DB door_labels.

    NEVER writes anything to the Hikvision device; respects the 401 circuit breaker.
    """
    if _effective_status(device) == "auth_error":
        return {
            "ok": False,
            "auth_error": True,
            "device_id": device.id,
            "device_name": device.name,
            "doors": {},
            "message": device.last_error or AUTH_ERROR_MESSAGE,
        }
    count = device.door_count if device.door_count > 0 else 1
    adapter = adapter_for_device(device)
    try:
        params = await asyncio.wait_for(adapter.get_door_params(count), timeout=20.0)
    except Exception as e:
        if getattr(adapter, "auth_failed", False):
            mark_device_auth_error(device, raw_401_body=getattr(adapter, "last_401_body", ""))
            await db.flush()
            return {
                "ok": False,
                "auth_error": True,
                "device_id": device.id,
                "device_name": device.name,
                "doors": {},
                "message": device.last_error or AUTH_ERROR_MESSAGE,
            }
        return {
            "ok": False,
            "auth_error": False,
            "device_id": device.id,
            "device_name": device.name,
            "doors": {},
            "message": str(e),
        }

    if getattr(adapter, "auth_failed", False):
        mark_device_auth_error(device, raw_401_body=getattr(adapter, "last_401_body", ""))
        await db.flush()
        return {
            "ok": False,
            "auth_error": True,
            "device_id": device.id,
            "device_name": device.name,
            "doors": {},
            "message": device.last_error or AUTH_ERROR_MESSAGE,
        }

    labels = parse_door_labels(getattr(device, "door_labels", None))
    fetched: dict[str, str] = {}
    for ch, info in params.items():
        raw_name = (info.get("door_name") or "").strip()
        if not raw_name:
            continue
        key = str(ch)
        entry = dict(labels.get(key) or {"code": "", "name": "", "room_no": "", "area": "", "isapi_door_name": ""})
        entry["isapi_door_name"] = raw_name
        labels[key] = entry
        fetched[key] = raw_name

    if fetched:
        device.door_labels = dump_door_labels(labels)
        db.add(device)
        await db.flush()
        await db.refresh(device)

    ser = serialize_device(device)
    return {
        "ok": True,
        "auth_error": False,
        "device_id": device.id,
        "device_name": device.name,
        "doors_read": len(fetched),
        "doors": fetched,
        "door_labels": ser["door_labels"],
        "door_label_list": ser["door_label_list"],
        "message": (
            f"Đã đọc tên {len(fetched)}/{count} cửa từ ISAPI (chỉ đọc)"
            if fetched
            else "Thiết bị không trả về doorName qua ISAPI"
        ),
    }


async def rename_device_door(
    db: AsyncSession,
    device: Device,
    door_no: int,
    door_name: str,
    door_code: str | None = None,
    push_to_device: bool = False,
) -> dict:
    """Rename a door channel in Device.door_labels (DB) and optionally push doorName via ISAPI."""
    try:
        dno = int(door_no)
    except (TypeError, ValueError):
        raise ValueError("Số kênh cửa không hợp lệ")
    max_ch = device.door_count if device.door_count > 0 else 1
    if dno < 1 or dno > max_ch:
        raise ValueError(f"Cửa {dno} không hợp lệ trên {device.name} (1..{max_ch})")
    clean_name = (door_name or "").strip()[:160]
    if not clean_name:
        raise ValueError("Tên cửa không được để trống")

    labels = parse_door_labels(getattr(device, "door_labels", None))
    key = str(dno)
    old_entry = dict(labels.get(key) or {"code": "", "name": "", "room_no": "", "area": "", "isapi_door_name": ""})
    old_name = old_entry.get("name", "")
    old_display = format_door_label(old_entry, dno)

    new_entry = dict(old_entry)
    new_entry["name"] = clean_name
    if door_code is not None:
        new_entry["code"] = door_code.strip()[:64]
    new_entry["custom"] = True

    device_push: dict | None = None
    if push_to_device:
        if _effective_status(device) == "auth_error":
            device_push = {
                "ok": False,
                "supported": False,
                "auth_error": True,
                "message": device.last_error or AUTH_ERROR_MESSAGE,
            }
        else:
            adapter = adapter_for_device(device)
            try:
                device_push = await asyncio.wait_for(adapter.set_door_name(dno, clean_name), timeout=15.0)
            except Exception as e:
                device_push = {
                    "ok": False,
                    "supported": False,
                    "auth_error": bool(getattr(adapter, "auth_failed", False)),
                    "message": str(e),
                }
            if device_push.get("auth_error") or getattr(adapter, "auth_failed", False):
                mark_device_auth_error(device, raw_401_body=getattr(adapter, "last_401_body", ""))
            elif device_push.get("ok"):
                new_entry["isapi_door_name"] = clean_name

    labels[key] = new_entry
    device.door_labels = dump_door_labels(labels)
    db.add(device)
    await db.flush()
    await db.refresh(device)
    invalidate_door_status_cache(device.id)

    ser = serialize_device(device)
    new_display = format_door_label(new_entry, dno)
    door_item = next((x for x in ser["door_label_list"] if x["door_no"] == dno), None)
    if not door_item:
        door_item = {
            "door_no": dno,
            "code": new_entry.get("code", ""),
            "name": new_entry.get("name", ""),
            "room_no": new_entry.get("room_no", ""),
            "area": new_entry.get("area", ""),
            "isapi_door_name": new_entry.get("isapi_door_name", ""),
            "display": new_display,
        }

    msg = f"Đã đổi tên {device.name} Cửa {dno} thành '{clean_name}'"
    if push_to_device and device_push:
        if device_push.get("ok"):
            msg += " · Đã ghi xuống thiết bị (ISAPI)"
        else:
            msg += f" · Lưu DB thành công nhưng chưa ghi được xuống thiết bị: {device_push.get('message', '')}"

    return {
        "ok": True,
        "device_id": device.id,
        "device_name": device.name,
        "door_no": dno,
        "old_name": old_name,
        "old_display": old_display,
        "new_name": clean_name,
        "new_display": new_display,
        "door": door_item,
        "door_labels": ser["door_labels"],
        "door_label_list": ser["door_label_list"],
        "push_to_device": bool(push_to_device),
        "device_push": device_push,
        "message": msg,
    }


async def check_all_devices(
    db: AsyncSession,
    update: bool = True,
    include_auth_error: bool = False,
    skip_busy_applying: bool = False,
    force: bool = False,
    apply_hysteresis: bool | None = None,
) -> list[dict]:
    """Probe active devices while respecting the 401 circuit breaker, liveness freshness, and hysteresis.

    - Devices in status='auth_error' are skipped automatically unless include_auth_error=True
      so background polling never triggers DS-K2604T 30-minute lockouts.
    - When `skip_busy_applying=True`, devices currently executing a bulk Apply are skipped
      so background probes never contend for sockets/Digest nonces on uIP/0.9 controllers.
    - During background polling (`skip_busy_applying=True` and `not force`):
      * Devices already online with an active AlertStream or recent successful ISAPI response
        within HEALTH_FRESHNESS_SECONDS skip redundant GET deviceInfo probes.
      * Transient timeouts require OFFLINE_FAILURE_THRESHOLD consecutive failures (and no
        active AlertStream / recent traffic) before flipping an online device to Offline.
    - Concurrency is capped at HEALTH_CHECK_CONCURRENCY (6) to protect embedded controllers.
    """
    from app.services import access_group_service, alert_stream

    devices = await get_devices(db, active_only=True)
    if not devices:
        return []

    is_background = bool(skip_busy_applying) and not bool(force)
    use_hysteresis = is_background if apply_hysteresis is None else bool(apply_hysteresis)
    now = datetime.now(timezone.utc)

    to_probe: list[Device] = []
    cooldown_probe_ids: set[int] = set()
    skipped_results: list[dict] = []
    for dev in devices:
        if not include_auth_error and _effective_status(dev) == "auth_error":
            # Safe zero-lockout self-healing: ONLY if this exact credential fingerprint previously
            # authenticated HTTP 200 OK AND cooldown has elapsed (or a previously-online device
            # saved with hardware lockStatus=lock has waited past unlockTime+15s after restart),
            # permit 1 single read-only probe (allow_auth_retry=False). Unverified passwords NEVER auto-probe.
            ram_ready = device_connection_manager.is_auth_cooldown_ready(
                dev.host, dev.port, dev.username or "", decrypt_secret(dev.password), bool(dev.use_https)
            )
            st_dev = device_connection_manager.get_state(dev.host, dev.port, bool(dev.use_https))
            persisted_ready = (
                not ram_ready
                and st_dev.auth_cooldown_until_mono is None
                and _is_persisted_lockout_ready(dev, now)
            )
            if ram_ready or persisted_ready:
                logger.info(
                    "Auth cooldown elapsed for previously-verified device %s (%s, persisted=%s); "
                    "running 1 safe recovery probe",
                    dev.name, dev.host, persisted_ready,
                )
                cooldown_probe_ids.add(dev.id)
                to_probe.append(dev)
            else:
                skipped_results.append({
                    "id": dev.id,
                    "name": dev.name,
                    "host": dev.host,
                    "port": dev.port,
                    "online": False,
                    "status": "auth_error",
                    "auth_error": True,
                    "skipped": True,
                    "message": dev.last_error or AUTH_ERROR_MESSAGE,
                })
        elif skip_busy_applying and access_group_service.is_device_busy_applying(dev):
            skipped_results.append({
                "id": dev.id,
                "name": dev.name,
                "host": dev.host,
                "port": dev.port,
                "online": bool(dev.is_online),
                "status": _effective_status(dev),
                "auth_error": False,
                "skipped": True,
                "busy_applying": True,
                "message": "Đang đồng bộ quyền truy cập (tạm nhường kết nối)",
            })
        elif is_background and dev.is_online and (
            alert_stream.alert_stream_manager.is_device_stream_healthy(dev.id)
            or device_connection_manager.has_recent_activity(
                dev.host, dev.port, max_age_seconds=HEALTH_FRESHNESS_SECONDS, use_https=bool(dev.use_https)
            )
        ):
            dev.status = "online"
            dev.is_online = True
            dev.last_error = None
            dev.last_seen = now
            device_connection_manager.record_success(dev.host, dev.port, bool(dev.use_https))
            skipped_results.append({
                "id": dev.id,
                "name": dev.name,
                "host": dev.host,
                "port": dev.port,
                "online": True,
                "status": "online",
                "auth_error": False,
                "skipped": True,
                "skipped_fresh": True,
                "message": "OK (live activity)",
            })
        else:
            to_probe.append(dev)

    sem = asyncio.Semaphore(HEALTH_CHECK_CONCURRENCY)

    async def probe(dev: Device) -> dict:
        async with sem:
            adapter = adapter_for_device(dev)
            is_cooldown_probe = dev.id in cooldown_probe_ids
            if isinstance(adapter, HikvisionAdapter) and is_background:
                adapter.priority = PRIORITY_BACKGROUND
            try:
                if is_cooldown_probe and isinstance(adapter, HikvisionAdapter):
                    health = await asyncio.wait_for(
                        adapter.get_health(allow_auth_retry=False), timeout=HEALTH_PROBE_TIMEOUT_SECONDS
                    )
                else:
                    health = await asyncio.wait_for(adapter.get_health(), timeout=HEALTH_PROBE_TIMEOUT_SECONDS)
                if (
                    not is_background
                    and not is_cooldown_probe
                    and not health.get("online")
                    and not (health.get("auth_error") or getattr(adapter, "auth_failed", False))
                ):
                    await asyncio.sleep(0.25)
                    health = await asyncio.wait_for(adapter.get_health(), timeout=HEALTH_PROBE_TIMEOUT_SECONDS)
                return {
                    "id": dev.id,
                    "online": bool(health.get("online")),
                    "auth_error": bool(health.get("auth_error") or getattr(adapter, "auth_failed", False)),
                    "raw_401_body": health.get("raw_401_body") or getattr(adapter, "last_401_body", ""),
                    "health": health,
                }
            except Exception as e:
                return {
                    "id": dev.id,
                    "online": False,
                    "auth_error": bool(getattr(adapter, "auth_failed", False)),
                    "raw_401_body": getattr(adapter, "last_401_body", ""),
                    "health": {"online": False, "message": f"{type(e).__name__}: {e}" if str(e) else type(e).__name__},
                }

    probes = await asyncio.gather(*(probe(d) for d in to_probe), return_exceptions=True)
    by_id = {d.id: d for d in to_probe}
    results: list[dict] = list(skipped_results)
    for item in probes:
        if isinstance(item, Exception):
            continue
        dev = by_id.get(item["id"])
        if dev is None:
            continue
        health = item["health"]
        auth_err = bool(item.get("auth_error"))
        online = bool(item.get("online")) and not auth_err
        transient_held = False
        failures = 0
        if auth_err:
            mark_device_auth_error(dev, raw_401_body=item.get("raw_401_body"))
            status_val = "auth_error"
            msg = dev.last_error or AUTH_ERROR_MESSAGE
            logger.warning("401 Circuit Breaker tripped for %s (%s): %s", dev.name, dev.host, msg)
        elif online:
            device_connection_manager.mark_authenticated(
                dev.host, dev.port, bool(dev.use_https),
                username=dev.username, password=decrypt_secret(dev.password),
            )
            device_connection_manager.record_success(dev.host, dev.port, bool(dev.use_https))
            dev.status = "online"
            dev.is_online = True
            dev.last_error = None
            dev.last_seen = now
            if health.get("model"):
                dev.model = health["model"]
            if health.get("serial"):
                dev.serial = health["serial"]
            if health.get("firmware"):
                dev.firmware = health["firmware"]
            if health.get("device_type"):
                dev.device_type = health["device_type"]
            status_val = "online"
            msg = health.get("message", "OK")
        else:
            failures = device_connection_manager.record_failure(dev.host, dev.port, bool(dev.use_https))
            stream_alive = alert_stream.alert_stream_manager.is_device_stream_healthy(dev.id)
            recent_alive = device_connection_manager.has_recent_activity(
                dev.host, dev.port, max_age_seconds=RECENT_ACTIVITY_GRACE_SECONDS, use_https=bool(dev.use_https)
            )
            if use_hysteresis and dev.is_online and (
                stream_alive or recent_alive or failures < OFFLINE_FAILURE_THRESHOLD
            ):
                transient_held = True
                online = True
                status_val = "online"
                msg = (
                    f"Transient probe failure ({failures}/{OFFLINE_FAILURE_THRESHOLD}; keeping online): "
                    f"{health.get('message') or 'Timeout'}"
                )
                logger.info(
                    "Health hysteresis holding %s (%s) online after transient failure %d/%d (stream=%s recent=%s): %s",
                    dev.name,
                    dev.host,
                    failures,
                    OFFLINE_FAILURE_THRESHOLD,
                    stream_alive,
                    recent_alive,
                    health.get("message") or "Timeout",
                )
            else:
                dev.status = "offline"
                dev.is_online = False
                dev.last_error = (health.get("message") or "Offline")[:500]
                status_val = "offline"
                msg = dev.last_error
        row_out = {
            "id": dev.id,
            "name": dev.name,
            "host": dev.host,
            "port": dev.port,
            "online": online,
            "status": status_val,
            "auth_error": auth_err,
            "skipped": False,
            "message": msg,
        }
        if transient_held:
            row_out["transient_failure"] = True
            row_out["consecutive_failures"] = failures
        results.append(row_out)
    if update:
        await db.flush()
    results.sort(key=lambda r: r["name"])
    return results


async def sync_events_log(db: AsyncSession, status: str, synced: int, skipped: int,
                          error: str | None = None) -> DeviceSyncLog:
    log_entry = DeviceSyncLog(
        status=status,
        events_synced=synced,
        events_skipped=skipped,
        error_message=error,
        synced_at=datetime.now(timezone.utc),
    )
    db.add(log_entry)
    await db.flush()
    await db.refresh(log_entry)
    return log_entry


async def get_device_door_statuses(
    device: Device,
    db: AsyncSession | None = None,
    timeout: float = 5.0,
    force: bool = False,
    use_cache: bool = True,
) -> dict:
    """Read live physical/logical door status for one device via AcsWorkStatus (GET only).

    Strictly respects the 401 circuit breaker, skips offline/busy-applying devices without calling
    ISAPI, applies short-TTL caching (DOOR_STATUS_CACHE_TTL_SECONDS) and single-flight coalescing
    so multiple browser tabs never multiply ISAPI traffic to embedded DS-K2604T controllers.
    """
    st = _effective_status(device)
    checked_at = datetime.now(timezone.utc).isoformat()
    base: dict = {
        "device_id": device.id,
        "device_name": device.name,
        "host": device.host,
        "port": device.port,
        "model": device.model or "",
        "area_name": getattr(device, "area_name", None) or "",
        "door_count": int(device.door_count or 0),
        "status": st,
        "is_online": bool(device.is_online and st != "auth_error"),
        "is_auth_error": st == "auth_error",
        "is_attendance_only": int(device.door_count or 0) <= 0,
        "checked_at": checked_at,
        "tripped_auth_error": False,
    }

    # 1) 401 Circuit Breaker: never call ISAPI on auth_error devices
    if st == "auth_error":
        return {
            **base,
            "ok": False,
            "supported": False,
            "skipped": True,
            "auth_error": True,
            "doors": [],
            "message": device.last_error or AUTH_ERROR_MESSAGE,
        }

    # 2) Offline / inactive devices: skip ISAPI
    if not device.is_active or not device.is_online:
        return {
            **base,
            "ok": False,
            "supported": False,
            "skipped": True,
            "auth_error": False,
            "doors": [],
            "message": "Thiết bị đang Offline",
        }

    # 3) Attendance-only terminal (e.g. DS-K1A802AMF-B with door_count=0)
    if int(device.door_count or 0) <= 0:
        return {
            **base,
            "ok": True,
            "supported": False,
            "skipped": False,
            "auth_error": False,
            "doors": [],
            "message": "Máy chấm công (không có relay cửa)",
        }

    # 4) Yield to active bulk Apply job so we never contend on uIP/0.9 sockets / Digest nonces
    from app.services import access_group_service
    if access_group_service.is_device_busy_applying(device):
        cached_doors = [dict(d) for d in _LAST_DOOR_STATUS_CACHE.get(device.id, [])]
        return {
            **base,
            "ok": True,
            "supported": True,
            "skipped": True,
            "busy_applying": True,
            "auth_error": False,
            "doors": cached_doors,
            "message": "Đang đồng bộ quyền truy cập (tạm nhường kết nối)...",
        }

    # 5) Short-TTL cache hit (unless manual force refresh)
    dkey = _door_cache_key(device)
    if use_cache and not force:
        cached_entry = _DOOR_STATUS_TTL_CACHE.get(dkey)
        if cached_entry is not None:
            cached_ts, cached_payload = cached_entry
            if (time.monotonic() - cached_ts) <= DOOR_STATUS_CACHE_TTL_SECONDS:
                return {**cached_payload, "doors": [dict(d) for d in cached_payload.get("doors", [])], "cached": True}
            _DOOR_STATUS_TTL_CACHE.pop(dkey, None)
    elif force:
        _DOOR_STATUS_TTL_CACHE.pop(dkey, None)

    async def _do_fetch() -> dict:
        adapter = adapter_for_device(device)
        if isinstance(adapter, HikvisionAdapter) and not force:
            adapter.priority = PRIORITY_BACKGROUND
        try:
            res = await asyncio.wait_for(
                adapter.get_door_statuses(door_count=device.door_count, timeout=timeout),
                timeout=timeout + 1.5,
            )
        except Exception as e:
            auth_err = bool(getattr(adapter, "auth_failed", False))
            if auth_err:
                mark_device_auth_error(device, raw_401_body=getattr(adapter, "last_401_body", ""))
                return {
                    **base,
                    "status": "auth_error",
                    "is_online": False,
                    "is_auth_error": True,
                    "tripped_auth_error": True,
                    "ok": False,
                    "supported": False,
                    "skipped": False,
                    "auth_error": True,
                    "doors": [],
                    "message": device.last_error or AUTH_ERROR_MESSAGE,
                }
            return {
                **base,
                "ok": False,
                "supported": False,
                "skipped": False,
                "auth_error": False,
                "doors": [],
                "message": str(e) or type(e).__name__,
            }

        if res.get("auth_error") or getattr(adapter, "auth_failed", False):
            mark_device_auth_error(device, raw_401_body=getattr(adapter, "last_401_body", ""))
            return {
                **base,
                "status": "auth_error",
                "is_online": False,
                "is_auth_error": True,
                "tripped_auth_error": True,
                "ok": False,
                "supported": False,
                "skipped": False,
                "auth_error": True,
                "doors": [],
                "message": device.last_error or AUTH_ERROR_MESSAGE,
            }

        device_connection_manager.record_success(device.host, device.port, bool(device.use_https))
        labels = parse_door_labels(getattr(device, "door_labels", None))
        enriched_doors: list[dict] = []
        for d in res.get("doors", []):
            door_no = int(d["door_no"])
            entry = labels.get(str(door_no), {})
            label_spare = _is_spare_door_label(entry)
            enriched_doors.append({
                **d,
                "code": entry.get("code", ""),
                "name": entry.get("name", ""),
                "room_no": entry.get("room_no", ""),
                "area": entry.get("area", ""),
                "isapi_door_name": entry.get("isapi_door_name", ""),
                "display": format_door_label(entry, door_no),
                "label_is_spare": label_spare,
                "is_spare": (d.get("reader_online") is False) and label_spare,
            })

        out = {
            **base,
            "ok": bool(res.get("ok")),
            "supported": bool(res.get("supported")),
            "skipped": False,
            "auth_error": False,
            "doors": enriched_doors,
            "message": res.get("message", "OK"),
            "meta": res.get("meta", {}),
        }
        if res.get("ok") and enriched_doors:
            _LAST_DOOR_STATUS_CACHE[device.id] = [dict(d) for d in enriched_doors]
        if res.get("ok") and use_cache:
            _DOOR_STATUS_TTL_CACHE[dkey] = (time.monotonic(), {**out, "doors": [dict(d) for d in enriched_doors]})
        return out

    # 6) Single-flight coalescing per device (for non-force requests)
    loop_key = (id(asyncio.get_running_loop()), dkey)
    if not force:
        existing_task = _DEVICE_DOOR_INFLIGHT.get(loop_key)
        if existing_task is not None and not existing_task.done():
            shared_res = await asyncio.shield(existing_task)
            result = {**shared_res, "doors": [dict(d) for d in shared_res.get("doors", [])], "coalesced": True}
        else:
            task = asyncio.create_task(_do_fetch())
            _DEVICE_DOOR_INFLIGHT[loop_key] = task
            try:
                result = await asyncio.shield(task)
            finally:
                if _DEVICE_DOOR_INFLIGHT.get(loop_key) is task:
                    _DEVICE_DOOR_INFLIGHT.pop(loop_key, None)
    else:
        result = await _do_fetch()

    if result.get("tripped_auth_error") and db is not None:
        mark_device_auth_error(device)
        db.add(device)
        await db.flush()
    return result


async def get_all_doors_status(
    db: AsyncSession,
    area_name: str | None = None,
    timeout: float = 5.0,
    max_concurrency: int = ALL_DOORS_MAX_CONCURRENCY,
    force: bool = False,
    use_cache: bool = True,
) -> dict:
    """Concurrently read live door status across all active devices (GET only) with single-flight + TTL cache."""
    from app.services import access_group_service

    devices = await get_devices(db, active_only=True, area_name=area_name)
    state_sig = tuple(
        (
            d.id,
            (d.host or "").strip(),
            int(d.port or 80),
            bool(d.is_online),
            _effective_status(d),
            bool(access_group_service.is_device_busy_applying(d)),
        )
        for d in devices
    )
    cache_key = (area_name or "*", state_sig)

    if use_cache and not force:
        cached = _ALL_DOORS_TTL_CACHE.get(cache_key)
        if cached is not None:
            cached_ts, cached_payload = cached
            if (time.monotonic() - cached_ts) <= DOOR_STATUS_CACHE_TTL_SECONDS:
                return {
                    **cached_payload,
                    "summary": dict(cached_payload["summary"]),
                    "devices": [dict(d) for d in cached_payload["devices"]],
                    "tripped_auth_error": False,
                    "cached": True,
                }
            _ALL_DOORS_TTL_CACHE.pop(cache_key, None)
    elif force:
        invalidate_door_status_cache()

    async def _run_sweep() -> dict:
        t0 = time.perf_counter()
        sem = asyncio.Semaphore(max(1, int(max_concurrency)))

        async def _fetch_one(dev: Device) -> dict:
            async with sem:
                # Never touch shared AsyncSession concurrently inside gather
                return await get_device_door_statuses(
                    dev, db=None, timeout=timeout, force=force, use_cache=use_cache
                )

        raw_results = await asyncio.gather(*(_fetch_one(d) for d in devices), return_exceptions=True)

        device_results: list[dict] = []
        tripped_ids: list[int] = []
        for dev, item in zip(devices, raw_results):
            if isinstance(item, Exception):
                device_results.append({
                    "device_id": dev.id,
                    "device_name": dev.name,
                    "host": dev.host,
                    "port": dev.port,
                    "model": dev.model or "",
                    "area_name": getattr(dev, "area_name", None) or "",
                    "door_count": int(dev.door_count or 0),
                    "status": _effective_status(dev),
                    "is_online": bool(dev.is_online and _effective_status(dev) != "auth_error"),
                    "is_auth_error": _effective_status(dev) == "auth_error",
                    "is_attendance_only": int(dev.door_count or 0) <= 0,
                    "ok": False,
                    "supported": False,
                    "skipped": False,
                    "auth_error": False,
                    "doors": [],
                    "message": str(item),
                    "checked_at": datetime.now(timezone.utc).isoformat(),
                })
                continue
            item_copy = dict(item)
            if item_copy.pop("tripped_auth_error", False):
                tripped_ids.append(dev.id)
            device_results.append(item_copy)

        summary = {
            "total_devices": len(device_results),
            "online_devices": sum(1 for r in device_results if r["is_online"]),
            "door_controllers": sum(1 for r in device_results if not r["is_attendance_only"]),
            "attendance_devices": sum(1 for r in device_results if r["is_attendance_only"]),
            "auth_error_devices": sum(1 for r in device_results if r["is_auth_error"]),
            "offline_devices": sum(1 for r in device_results if not r["is_online"] and not r["is_auth_error"]),
            "queried_ok": sum(1 for r in device_results if r["ok"] and r["supported"]),
            "total_channels": 0,
            "active_doors": 0,
            "spare_channels": 0,
            "locked": 0,
            "lock_locked": 0,
            "unlocked": 0,
            "magnetic_open": 0,
            "open_any": 0,
            "remain_open": 0,
            "remain_closed": 0,
            "special_mode": 0,
            "alarm": 0,
        }

        for dev_res in device_results:
            for d in dev_res.get("doors", []):
                summary["total_channels"] += 1
                reader_on = d.get("reader_online")
                is_active_door = (reader_on is True) or (reader_on is None and not d.get("label_is_spare"))
                if is_active_door:
                    summary["active_doors"] += 1
                else:
                    summary["spare_channels"] += 1

                lock_st = d.get("lock_state")
                mag_st = d.get("magnetic_state")
                mode_st = d.get("mode_state")
                if d.get("is_alarm"):
                    summary["alarm"] += 1
                if mode_st == "remain_open":
                    summary["remain_open"] += 1
                    summary["special_mode"] += 1
                elif mode_st == "remain_closed":
                    summary["remain_closed"] += 1
                    summary["special_mode"] += 1

                is_open_now = (lock_st == "unlocked") or (mag_st == "open")
                if lock_st == "unlocked":
                    summary["unlocked"] += 1
                if mag_st == "open":
                    summary["magnetic_open"] += 1
                if is_open_now:
                    summary["open_any"] += 1
                elif is_active_door and lock_st == "locked":
                    summary["locked"] += 1

                if is_active_door and lock_st == "locked":
                    summary["lock_locked"] += 1

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        payload = {
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_ms": elapsed_ms,
            "tripped_auth_error": bool(tripped_ids),
            "_tripped_ids": tripped_ids,
            "summary": summary,
            "devices": device_results,
        }
        if use_cache and not tripped_ids:
            _ALL_DOORS_TTL_CACHE[cache_key] = (
                time.monotonic(),
                {
                    "checked_at": payload["checked_at"],
                    "elapsed_ms": payload["elapsed_ms"],
                    "summary": dict(summary),
                    "devices": [dict(d) for d in device_results],
                },
            )
        return payload

    loop_key = (id(asyncio.get_running_loop()), cache_key)
    coalesced = False
    if not force:
        existing_task = _ALL_DOORS_INFLIGHT.get(loop_key)
        if existing_task is not None and not existing_task.done():
            raw_payload = await asyncio.shield(existing_task)
            coalesced = True
        else:
            task = asyncio.create_task(_run_sweep())
            _ALL_DOORS_INFLIGHT[loop_key] = task
            try:
                raw_payload = await asyncio.shield(task)
            finally:
                if _ALL_DOORS_INFLIGHT.get(loop_key) is task:
                    _ALL_DOORS_INFLIGHT.pop(loop_key, None)
    else:
        raw_payload = await _run_sweep()

    out = {
        **raw_payload,
        "summary": dict(raw_payload["summary"]),
        "devices": [dict(d) for d in raw_payload["devices"]],
    }
    tripped_ids = list(out.pop("_tripped_ids", []) or [])
    if coalesced:
        out["coalesced"] = True
    if tripped_ids:
        by_id = {d.id: d for d in devices}
        for tid in tripped_ids:
            dev_obj = by_id.get(tid)
            if dev_obj is not None:
                mark_device_auth_error(dev_obj)
                db.add(dev_obj)
        await db.flush()
    return out


async def get_device_count(db: AsyncSession) -> dict:
    total = (await db.execute(select(func.count(Device.id)))).scalar() or 0
    online = (await db.execute(
        select(func.count(Device.id)).where(Device.is_online.is_(True), Device.status != "auth_error")
    )).scalar() or 0
    auth_error = (await db.execute(
        select(func.count(Device.id)).where(Device.status == "auth_error")
    )).scalar() or 0
    active = (await db.execute(select(func.count(Device.id)).where(Device.is_active.is_(True)))).scalar() or 0
    return {
        "total": total,
        "online": online,
        "offline": max(0, total - online - auth_error),
        "auth_error": auth_error,
        "active": active,
    }

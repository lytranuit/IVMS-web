import asyncio
import json
import logging
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.event_json import load_event_json
from app.adapters.device_connection_manager import (
    PRIORITY_INTERACTIVE,
    credential_fingerprint,
    device_connection_manager,
    is_goahead_webs_server,
    is_no_preemptive_digest_model,
)
from app.adapters.hikvision_adapter import (
    format_hikvision_auth_error,
    parse_hikvision_auth_error_detail,
)
from app.core.database import async_session_factory
from app.core.security import decrypt_secret
from app.models.device import Device

logger = logging.getLogger("hik-access")

HEARTBEAT_EVENT_TYPES = {"heartbeat", "videoloss", "keepalive"}
MAX_STREAM_BUFFER_BYTES = 4 * 1024 * 1024
FAST_POLL_INTERVAL_SECONDS = 20
SLOT_BUSY_RETRY_MIN_SECONDS = 120.0
SLOT_BUSY_RETRY_MAX_SECONDS = 600.0
SLOT_BUSY_FRIENDLY_MESSAGE = (
    "Kênh AlertStream đơn của thiết bị đang được giữ bởi iVMS-4200 khác trong LAN "
    f"(deployExceedMax) — hệ thống đã tự chuyển sang quét tối ưu {FAST_POLL_INTERVAL_SECONDS}s/lần "
    "(Keep-Alive), vẫn nhận đủ 100% sự kiện sang SQL Server"
)


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _to_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _normalize_alert_dict(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize a parsed Hikvision alert JSON/XML dict into AcsEvent-compatible dict.

    Returns None for heartbeats or non-access-control empty notifications.
    """
    if not isinstance(payload, dict):
        return None

    event_type = str(payload.get("eventType") or "").strip()
    if event_type.lower() in HEARTBEAT_EVENT_TYPES:
        return None
    if "heartbeat" in payload and not payload.get("AccessControllerEvent"):
        return None

    ace = payload.get("AccessControllerEvent")
    if isinstance(ace, dict):
        src = ace
    else:
        src = payload

    # Skip pure non-access-control payloads that have no AC fields
    has_ac_fields = any(
        src.get(k) not in (None, "")
        for k in (
            "majorEventType", "major", "subEventType", "minor",
            "employeeNoString", "employeeNo", "cardNo", "serialNo",
            "currentVerifyMode", "verifyMode", "doorNo",
        )
    )
    if not has_ac_fields and event_type.lower() != "accesscontrollerevent":
        return None

    major = _to_int(src.get("majorEventType") if src.get("majorEventType") is not None else src.get("major"))
    minor = _to_int(src.get("subEventType") if src.get("subEventType") is not None else src.get("minor"))
    if major is None and (isinstance(ace, dict) or event_type.lower() == "accesscontrollerevent"):
        major = 5

    serial_no = src.get("serialNo")
    if serial_no is None:
        serial_no = payload.get("serialNo")

    time_val = (
        src.get("time")
        or src.get("eventTime")
        or payload.get("dateTime")
        or payload.get("time")
        or datetime.now(timezone.utc).isoformat()
    )

    raw_emp = (
        src.get("employeeNoString")
        or src.get("employeeNo")
        or payload.get("employeeNoString")
        or payload.get("employeeNo")
        or ""
    )
    emp_no = str(raw_emp).strip()
    if emp_no == "0":
        emp_no = ""
    card_no = src.get("cardNo") or payload.get("cardNo") or ""
    card_no = str(card_no).strip()
    name = (
        src.get("name")
        or src.get("personName")
        or payload.get("name")
        or payload.get("personName")
        or ""
    )
    name = str(name).strip()

    door_no = _to_int(
        src.get("doorNo")
        if src.get("doorNo") is not None
        else (src.get("cardReaderNo") if src.get("cardReaderNo") is not None else payload.get("channelID"))
    )
    verify_mode = (
        src.get("currentVerifyMode")
        or src.get("verifyMode")
        or src.get("mask")
        or payload.get("currentVerifyMode")
    )
    attendance_status = src.get("attendanceStatus") or payload.get("attendanceStatus")

    normalized: dict[str, Any] = {
        "serialNo": _to_int(serial_no) if _to_int(serial_no) is not None else serial_no,
        "time": str(time_val),
        "major": major,
        "minor": minor,
        "employeeNoString": emp_no or None,
        "name": name or None,
        "cardNo": card_no or None,
        "doorNo": door_no,
        "currentVerifyMode": str(verify_mode).strip() if verify_mode else None,
        "attendanceStatus": str(attendance_status).strip() if attendance_status else None,
        "ipAddress": str(payload.get("ipAddress") or src.get("ipAddress") or "").strip() or None,
        "macAddress": str(payload.get("macAddress") or src.get("macAddress") or "").strip() or None,
        "serialNumber": str(
            payload.get("serialNumber")
            or payload.get("deviceID")
            or src.get("serialNumber")
            or ""
        ).strip() or None,
        "eventType": event_type or "AccessControllerEvent",
    }
    return normalized


def _parse_xml_alert(text: str) -> dict[str, Any] | None:
    try:
        root = ET.fromstring(text.strip())
    except Exception:
        return None
    data: dict[str, Any] = {}
    for child in root:
        tag = _strip_ns(child.tag)
        if len(child):
            nested: dict[str, Any] = {}
            for sub in child:
                nested[_strip_ns(sub.tag)] = (sub.text or "").strip()
            data[tag] = nested
        else:
            data[tag] = (child.text or "").strip()
    return _normalize_alert_dict(data)


def _parse_single_part(raw_part: bytes, part_content_type: str = "") -> dict[str, Any] | None:
    ct = (part_content_type or "").lower()
    if ct.startswith("image/") or ct.startswith("application/octet-stream"):
        return None
    text = raw_part.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            obj = load_event_json(text)
        except Exception:
            return None
        return _normalize_alert_dict(obj)
    if text.startswith("<"):
        return _parse_xml_alert(text)
    # Fallback: try to locate embedded JSON or XML alert in text
    xml_idx = text.find("<EventNotificationAlert")
    if xml_idx >= 0:
        end_idx = text.find("</EventNotificationAlert>", xml_idx)
        if end_idx >= 0:
            return _parse_xml_alert(text[xml_idx:end_idx + len("</EventNotificationAlert>")])
    json_idx = text.find("{")
    if json_idx >= 0:
        try:
            obj = load_event_json(text[json_idx:])
            return _normalize_alert_dict(obj)
        except Exception:
            return None
    return None


def _extract_boundary(content_type: str) -> bytes | None:
    if not content_type:
        return None
    m = re.search(r'boundary\s*=\s*"?([^";\r\n]+)"?', content_type, re.IGNORECASE)
    if not m:
        return None
    b = m.group(1).strip()
    if not b:
        return None
    if not b.startswith("--"):
        b = "--" + b
    return b.encode("ascii", errors="ignore")


def _split_mime_part(chunk: bytes) -> tuple[str, bytes]:
    """Split a MIME part into (content_type, body)."""
    sep = b"\r\n\r\n"
    idx = chunk.find(sep)
    if idx < 0:
        sep = b"\n\n"
        idx = chunk.find(sep)
    if idx < 0:
        return "", chunk.strip()
    header_bytes = chunk[:idx]
    body = chunk[idx + len(sep):]
    ct = ""
    for line in header_bytes.decode("latin1", errors="replace").splitlines():
        if line.lower().startswith("content-type:"):
            ct = line.split(":", 1)[1].strip()
            break
    return ct, body.strip()


def parse_hikvision_alert_payload(raw_bytes: bytes, content_type: str = "") -> list[dict[str, Any]]:
    """Parse Hikvision alertStream / httpHosts payload (multipart, JSON, or XML).

    Returns a list of normalized AcsEvent-compatible event dicts (heartbeats excluded).
    """
    if not raw_bytes or not raw_bytes.strip():
        return []

    events: list[dict[str, Any]] = []
    boundary = _extract_boundary(content_type)
    if boundary is None and b"--" in raw_bytes[:128]:
        first_line = raw_bytes.lstrip(b"\r\n").split(b"\n", 1)[0].strip()
        if first_line.startswith(b"--") and len(first_line) <= 80:
            boundary = first_line

    if boundary and boundary in raw_bytes:
        parts = raw_bytes.split(boundary)
        for part in parts:
            stripped = part.strip()
            if not stripped or stripped == b"--":
                continue
            if stripped.endswith(b"--"):
                stripped = stripped[:-2].strip()
            part_ct, part_body = _split_mime_part(stripped)
            ev = _parse_single_part(part_body, part_ct)
            if ev is not None:
                events.append(ev)
        return events

    ev = _parse_single_part(raw_bytes, content_type)
    if ev is not None:
        events.append(ev)
    return events


def extract_stream_frames(buffer: bytes, boundary: bytes | None = None) -> tuple[list[tuple[bytes, str]], bytes]:
    """Extract complete frames from an incremental alertStream byte buffer.

    Returns (frames, remaining_buffer) where each frame is (body_bytes, content_type).
    """
    frames: list[tuple[bytes, str]] = []
    if not buffer:
        return frames, b""

    effective_boundary = boundary
    if effective_boundary is None:
        m = re.search(rb"(?:^|\r?\n)(--[A-Za-z0-9_.'()+,-/:=?]{2,70})\r?\n", buffer)
        if m:
            effective_boundary = m.group(1)

    if effective_boundary and effective_boundary in buffer:
        parts = buffer.split(effective_boundary)
        # First segment before initial boundary is preamble; last segment may be incomplete
        for segment in parts[1:-1]:
            stripped = segment.strip()
            if not stripped or stripped == b"--":
                continue
            ct, body = _split_mime_part(stripped)
            if body:
                frames.append((body, ct))
        remainder = effective_boundary + parts[-1]
        if len(remainder) > MAX_STREAM_BUFFER_BYTES:
            remainder = b""
        return frames, remainder

    # Fallback: XML EventNotificationAlert frames without multipart boundary
    end_tag = b"</EventNotificationAlert>"
    while end_tag in buffer:
        end_idx = buffer.find(end_tag) + len(end_tag)
        start_idx = buffer.find(b"<EventNotificationAlert")
        if start_idx >= 0 and start_idx < end_idx:
            frames.append((buffer[start_idx:end_idx], "application/xml"))
        buffer = buffer[end_idx:]

    if len(buffer) > MAX_STREAM_BUFFER_BYTES:
        buffer = b""
    return frames, buffer


async def resolve_device_for_push(
    db: AsyncSession,
    item: dict[str, Any],
    client_ip: str | None = None,
) -> Device | None:
    """Match an incoming Hikvision HTTP push event to a configured Device."""
    serial = (item.get("serialNumber") or "").strip()
    if serial:
        dev = (await db.execute(
            select(Device).where(Device.serial == serial)
        )).scalar_one_or_none()
        if dev is not None:
            return dev

    payload_ip = (item.get("ipAddress") or "").strip()
    for candidate_ip in (payload_ip, (client_ip or "").strip()):
        if not candidate_ip:
            continue
        dev = (await db.execute(
            select(Device).where(Device.host == candidate_ip)
        )).scalars().first()
        if dev is not None:
            return dev

    mac = (item.get("macAddress") or "").strip().lower().replace("-", ":")
    if mac:
        devices = list((await db.execute(select(Device))).scalars().all())
        for dev in devices:
            if dev.serial and mac.replace(":", "") in dev.serial.lower():
                return dev
    return None


def _parse_alert_error_body(raw_body: bytes) -> tuple[str, str]:
    """Extract (subStatusCode, statusString) from Hikvision ISAPI XML or JSON error body."""
    if not raw_body:
        return "", ""
    text = raw_body.decode("utf-8", errors="replace").strip()
    if not text:
        return "", ""
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return (
                    str(obj.get("subStatusCode") or "").strip(),
                    str(obj.get("statusString") or "").strip(),
                )
        except Exception:
            pass
    if "<" in text:
        try:
            root = ET.fromstring(text)
            sub_code = ""
            status_str = ""
            for elem in root.iter():
                tag = _strip_ns(elem.tag)
                if tag == "subStatusCode" and elem.text:
                    sub_code = elem.text.strip()
                elif tag == "statusString" and elem.text:
                    status_str = elem.text.strip()
            return sub_code, status_str
        except Exception:
            pass
    m_sub = re.search(r"<subStatusCode>\s*([^<]+?)\s*</subStatusCode>", text, re.IGNORECASE)
    m_str = re.search(r"<statusString>\s*([^<]+?)\s*</statusString>", text, re.IGNORECASE)
    return (m_sub.group(1).strip() if m_sub else ""), (m_str.group(1).strip() if m_str else "")


class AlertStreamManager:
    """Manages read-only GET /ISAPI/Event/notification/alertStream connections to active devices."""

    def __init__(self):
        self._tasks: dict[int, asyncio.Task] = {}
        self._task_cred_fp: dict[int, tuple[str, int, bool, str]] = {}
        self._active_clients: dict[int, Any] = {}
        self._status: dict[int, dict[str, Any]] = {}
        self._last_activity_mono: dict[int, float] = {}
        self._needs_reconcile_device_ids: set[int] = set()
        self._running = False
        self._stop_event: asyncio.Event | None = None
        self._db_write_lock = asyncio.Lock()
        self._auth_retry_delay: float = 1.0

    def get_slot_busy_device_ids(self) -> list[int]:
        """Return device IDs currently in deployExceedMax (slot_busy) state for Fast-Poll."""
        return [
            int(st["device_id"])
            for st in self._status.values()
            if st.get("state") == "slot_busy" and st.get("device_id") is not None
        ]

    def get_connected_device_ids(self) -> set[int]:
        """Return device IDs with a healthy live AlertStream connection."""
        return {
            int(st["device_id"])
            for st in self._status.values()
            if st.get("state") == "connected" and st.get("device_id") is not None
        }

    def is_device_stream_healthy(self, device_id: int) -> bool:
        st = self._status.get(device_id)
        return bool(st is not None and st.get("state") == "connected")

    def get_last_activity_age(self, device_id: int) -> float | None:
        ts = self._last_activity_mono.get(device_id)
        if ts is None:
            return None
        return max(0.0, time.monotonic() - ts)

    def mark_needs_reconcile(self, device_id: int) -> None:
        self._needs_reconcile_device_ids.add(int(device_id))

    def consume_reconcile_request(self, device_id: int) -> bool:
        did = int(device_id)
        if did in self._needs_reconcile_device_ids:
            self._needs_reconcile_device_ids.discard(did)
            return True
        return False

    def record_fast_poll_result(
        self,
        device_id: int,
        synced: int = 0,
        error: str | None = None,
    ) -> None:
        st = self._status.get(device_id)
        if st is None:
            return
        now_iso = datetime.now(timezone.utc).isoformat()
        st["last_fast_poll_at"] = now_iso
        if synced > 0:
            st["events_received"] = int(st.get("events_received") or 0) + int(synced)
            st["last_event_at"] = now_iso
        if error and st.get("state") == "slot_busy":
            st["fast_poll_error"] = str(error)[:200]
        else:
            st["fast_poll_error"] = None

    def get_status(self) -> dict[str, Any]:
        items = sorted(self._status.values(), key=lambda x: x.get("device_name", ""))
        connected = sum(1 for x in items if x.get("state") == "connected")
        unsupported = sum(1 for x in items if x.get("state") == "unsupported")
        slot_busy = sum(1 for x in items if x.get("state") == "slot_busy")
        supported = len(items) - unsupported
        active_streams = connected + slot_busy
        return {
            "running": self._running,
            "total_streams": len(items),
            "supported_streams": supported,
            "connected_streams": connected,
            "slot_busy_streams": slot_busy,
            "fast_poll_streams": slot_busy,
            "active_streams": active_streams,
            "fast_poll_interval_seconds": FAST_POLL_INTERVAL_SECONDS,
            "unsupported_streams": unsupported,
            "devices": items,
        }

    async def _ingest_stream_event(self, device_id: int, item: dict[str, Any]) -> bool:
        from app.services import backup_service, event_service, sql_server_service

        if backup_service.is_restore_in_progress():
            return False

        async with event_service.get_event_write_lock():
            async with async_session_factory() as db:
                try:
                    device = await db.get(Device, device_id)
                    if device is None:
                        return False
                    ev = await event_service.ingest_raw_event_record(db, device, item)
                    if ev is None:
                        return False
                    await db.commit()
                    try:
                        sql_server_service.notify_new_events()
                    except Exception as notify_err:
                        logger.debug("AlertStream SQL notify failed: %s", notify_err)
                    return True
                except Exception as e:
                    await db.rollback()
                    logger.warning("AlertStream ingest failed for device #%s: %s", device_id, e)
                    return False

    async def _trip_auth_error(
        self,
        device_id: int,
        message: str | None = None,
        raw_401_body: str | bytes | None = None,
    ) -> None:
        from app.services import event_service
        from app.services.device_service import mark_device_auth_error

        async with event_service.get_event_write_lock():
            async with async_session_factory() as db:
                try:
                    device = await db.get(Device, device_id)
                    if device is not None:
                        mark_device_auth_error(device, message=message, raw_401_body=raw_401_body)
                        await db.commit()
                except Exception as e:
                    await db.rollback()
                    logger.warning("AlertStream failed to mark auth_error for device #%s: %s", device_id, e)

    async def _stream_device(self, device_info: dict[str, Any], stop_event: asyncio.Event):
        from app.services.factory_catalog import AUTH_ERROR_MESSAGE

        device_id = device_info["id"]
        device_name = device_info["name"]
        scheme = "https" if device_info["use_https"] else "http"
        url = f"{scheme}://{device_info['host']}:{device_info['port']}/ISAPI/Event/notification/alertStream"

        st = self._status.setdefault(device_id, {
            "device_id": device_id,
            "device_name": device_name,
            "host": device_info["host"],
            "state": "connecting",
            "mode": "alert_stream",
            "fast_poll_interval": None,
            "events_received": 0,
            "last_event_at": None,
            "last_fast_poll_at": None,
            "last_error": None,
            "sub_status_code": None,
            "next_retry_seconds": None,
            "reconnects": 0,
        })
        backoff = 3.0
        slot_busy_backoff = SLOT_BUSY_RETRY_MIN_SECONDS
        has_connected_once = False
        stale_retry_used = False

        while not stop_event.is_set():
            if st.get("state") != "slot_busy":
                st["state"] = "connecting"
            wait_seconds = backoff
            # Always create a fresh DigestAuth per reconnect so a 5-10 min old expired nonce
            # is never reused on DS-K1A802AMF-B / embedded webs servers (which return 401 stale="false").
            auth = httpx.DigestAuth(device_info["username"], device_info["password"])
            try:
                # Longer read timeout (300s) prevents needless reconnect churn on quiet uIP/0.9 controllers
                timeout = httpx.Timeout(connect=10.0, read=300.0, write=10.0, pool=10.0)
                client = httpx.AsyncClient(verify=False, timeout=timeout)
                self._active_clients[device_id] = client
                try:
                    async with client:
                        # Serialize ONLY the Digest auth handshake with the per-device slot so
                        # AlertStream and HikvisionAdapter (poller/health) never contend on
                        # GoAhead webs Digest nonces; release the slot immediately before streaming.
                        stream_cm = client.stream("GET", url, auth=auth)
                        async with device_connection_manager.acquire_device_slot(
                            device_info["host"], device_info["port"], priority=PRIORITY_INTERACTIVE
                        ):
                            resp = await stream_cm.__aenter__()
                            # AlertStream negotiated a fresh server nonce which may have evicted any
                            # older cached DigestAuth nonce in DeviceRuntimeState -> purge it cleanly.
                            device_connection_manager.clear_auth_cache(
                                device_info["host"], device_info["port"], device_info["use_https"]
                            )
                            srv_hdr = resp.headers.get("server", "") if hasattr(resp, "headers") else ""
                            if is_goahead_webs_server(srv_hdr):
                                device_connection_manager.get_state(
                                    device_info["host"], device_info["port"], device_info["use_https"]
                                ).mark_server_fingerprint(server_header=srv_hdr)
                        try:
                            if resp.status_code == 401:
                                err_body_401 = b""
                                try:
                                    err_body_401 = await resp.aread()
                                except Exception:
                                    err_body_401 = b""
                                detail_401 = parse_hikvision_auth_error_detail(err_body_401)
                                www_auth = resp.headers.get("www-authenticate", "") or ""
                                is_stale = bool(re.search(r'\bstale\s*=\s*"?true"?', www_auth, re.I))
                                explicit_reject = bool(
                                    detail_401.get("is_locked")
                                    or detail_401.get("retry_login_time") is not None
                                )
                                # If this stream ALREADY authenticated OK earlier in this session
                                # (or server explicitly flagged stale=true) AND the device did NOT
                                # report hardware lockout or wrong-password retryLoginTime, allow
                                # 1 single clean serialized retry before tripping Circuit Breaker.
                                if (has_connected_once or is_stale) and not stale_retry_used and not explicit_reject:
                                    stale_retry_used = True
                                    st["state"] = "reconnecting"
                                    st["last_error"] = "HTTP 401 (nonce refresh retry 1/1)"
                                    logger.info(
                                        "AlertStream %s (%s) received 401 after previous valid auth (stale=%s, detail=%s); "
                                        "retrying once with fresh DigestAuth before tripping 401 Circuit Breaker",
                                        device_name,
                                        device_info["host"],
                                        is_stale,
                                        detail_401 or "none",
                                    )
                                    wait_seconds = self._auth_retry_delay
                                else:
                                    verified, cooldown = device_connection_manager.record_auth_failure(
                                        device_info["host"],
                                        device_info["port"],
                                        device_info["username"],
                                        device_info["password"],
                                        device_info["use_https"],
                                        unlock_seconds=detail_401.get("unlock_time"),
                                    )
                                    err_msg = format_hikvision_auth_error(
                                        err_body_401,
                                        verified_before=verified,
                                        cooldown_seconds=cooldown,
                                        default_message=AUTH_ERROR_MESSAGE,
                                    )
                                    # 401 Circuit Breaker: stop immediately, NEVER loop
                                    st["state"] = "auth_error"
                                    st["mode"] = "stopped"
                                    st["fast_poll_interval"] = None
                                    st["sub_status_code"] = detail_401.get("sub_status_code") or "unauthorized"
                                    st["last_error"] = err_msg
                                    logger.warning(
                                        "AlertStream 401 Circuit Breaker tripped for %s (%s): detail=%s verified=%s cooldown=%s",
                                        device_name,
                                        device_info["host"],
                                        detail_401 or err_body_401.decode("utf-8", errors="replace")[:160],
                                        verified,
                                        cooldown,
                                    )
                                    try:
                                        try:
                                            await self._trip_auth_error(
                                                device_id, message=err_msg, raw_401_body=err_body_401
                                            )
                                        except TypeError:
                                            await self._trip_auth_error(device_id)
                                    except Exception as trip_err:
                                        logger.warning(
                                            "AlertStream _trip_auth_error failed for %s: %s",
                                            device_name, trip_err,
                                        )
                                    return
                            elif resp.status_code != 200:
                                has_connected_once = True
                                stale_retry_used = False
                                device_connection_manager.mark_authenticated(
                                    device_info["host"],
                                    device_info["port"],
                                    device_info["use_https"],
                                    username=device_info["username"],
                                    password=device_info["password"],
                                )
                                err_body = await resp.aread()
                                sub_code, status_str = _parse_alert_error_body(err_body)
                                st["sub_status_code"] = sub_code or None
                                if sub_code.lower() == "deployexceedmax":
                                    st["state"] = "slot_busy"
                                    st["mode"] = "fast_poll"
                                    st["fast_poll_interval"] = FAST_POLL_INTERVAL_SECONDS
                                    st["last_error"] = SLOT_BUSY_FRIENDLY_MESSAGE
                                    st["reconnects"] = int(st.get("reconnects") or 0) + 1
                                    wait_seconds = slot_busy_backoff
                                    st["next_retry_seconds"] = int(wait_seconds)
                                    # Exponential backoff (120s -> 240s -> 480s -> 600s) avoids hammering occupied slots
                                    slot_busy_backoff = min(slot_busy_backoff * 2.0, SLOT_BUSY_RETRY_MAX_SECONDS)
                                    self._last_activity_mono[device_id] = time.monotonic()
                                    device_connection_manager.record_success(
                                        device_info["host"], device_info["port"], device_info["use_https"]
                                    )
                                    logger.info(
                                        "AlertStream %s (%s) deployExceedMax (slot busy) — Fast-Poll %ds active; retry alertStream in %.0fs",
                                        device_name,
                                        device_info["host"],
                                        FAST_POLL_INTERVAL_SECONDS,
                                        wait_seconds,
                                    )
                                elif resp.status_code == 404 or sub_code.lower() == "notsupport":
                                    st["state"] = "unsupported"
                                    st["mode"] = "poller"
                                    st["fast_poll_interval"] = None
                                    st["last_error"] = (
                                        f"HTTP {resp.status_code} ({sub_code or 'notSupport'}): "
                                        "Thiết bị không hỗ trợ alertStream — dùng Poller 60s"
                                    )
                                    self._last_activity_mono[device_id] = time.monotonic()
                                    device_connection_manager.record_success(
                                        device_info["host"], device_info["port"], device_info["use_https"]
                                    )
                                    logger.info(
                                        "AlertStream %s (%s) unsupported (%s); relying on Poller 60s",
                                        device_name,
                                        device_info["host"],
                                        sub_code or resp.status_code,
                                    )
                                    return
                                else:
                                    detail = f"HTTP {resp.status_code}"
                                    if sub_code:
                                        detail += f" ({sub_code})"
                                    elif status_str:
                                        detail += f" ({status_str})"
                                    st["state"] = "error"
                                    st["last_error"] = detail
                                    raise RuntimeError(detail)
                            else:
                                resp_ct = (resp.headers.get("content-type", "") or "").lower()
                                resp_cl = resp.headers.get("content-length")
                                is_finite_non_multipart = bool(resp_cl is not None and "multipart" not in resp_ct)
                                stream_started_mono = time.monotonic()
                                events_in_session = 0
                                has_connected_once = True
                                stale_retry_used = False
                                device_connection_manager.mark_authenticated(
                                    device_info["host"],
                                    device_info["port"],
                                    device_info["use_https"],
                                    username=device_info["username"],
                                    password=device_info["password"],
                                )
                                prev_reconnects = int(st.get("reconnects") or 0)
                                if not is_finite_non_multipart:
                                    st["state"] = "connected"
                                    st["mode"] = "alert_stream"
                                    st["fast_poll_interval"] = None
                                    st["last_error"] = None
                                    st["sub_status_code"] = None
                                    st["next_retry_seconds"] = None
                                self._last_activity_mono[device_id] = time.monotonic()
                                device_connection_manager.record_success(
                                    device_info["host"], device_info["port"], device_info["use_https"]
                                )
                                if prev_reconnects > 0 and not is_finite_non_multipart:
                                    # Trigger immediate reconciliation poll on reconnect to catch missed events
                                    self._needs_reconcile_device_ids.add(device_id)
                                boundary = _extract_boundary(resp.headers.get("content-type", ""))
                                buf = b""

                                async for chunk in resp.aiter_bytes():
                                    if stop_event.is_set():
                                        break
                                    if not chunk:
                                        continue
                                    self._last_activity_mono[device_id] = time.monotonic()
                                    device_connection_manager.record_success(
                                        device_info["host"], device_info["port"], device_info["use_https"]
                                    )
                                    buf += chunk
                                    frames, buf = extract_stream_frames(buf, boundary=boundary)
                                    for body_bytes, part_ct in frames:
                                        parsed = parse_hikvision_alert_payload(body_bytes, part_ct)
                                        for item in parsed:
                                            inserted = await self._ingest_stream_event(device_id, item)
                                            if inserted:
                                                events_in_session += 1
                                                st["events_received"] = int(st.get("events_received") or 0) + 1
                                                st["last_event_at"] = datetime.now(timezone.utc).isoformat()

                                stream_elapsed = time.monotonic() - stream_started_mono
                                if not stop_event.is_set():
                                    if is_finite_non_multipart or ("multipart" not in resp_ct and events_in_session == 0 and stream_elapsed < 5.0):
                                        # GoAhead webs (DS-K1A802AMF-B) returns HTTP 200 Content-Length: 40
                                        # (<?xml version="1.0" encoding="UTF-8"?>) and closes immediately when
                                        # the single alertStream slot is already held. Switch to Fast-Poll +
                                        # exponential backoff instead of hammering reconnects every 3s.
                                        st["state"] = "slot_busy"
                                        st["mode"] = "fast_poll"
                                        st["fast_poll_interval"] = FAST_POLL_INTERVAL_SECONDS
                                        st["sub_status_code"] = "streamBusyEmpty200"
                                        st["last_error"] = SLOT_BUSY_FRIENDLY_MESSAGE
                                        st["reconnects"] = int(st.get("reconnects") or 0) + 1
                                        wait_seconds = slot_busy_backoff
                                        st["next_retry_seconds"] = int(wait_seconds)
                                        slot_busy_backoff = min(slot_busy_backoff * 2.0, SLOT_BUSY_RETRY_MAX_SECONDS)
                                        logger.info(
                                            "AlertStream %s (%s) returned finite non-multipart HTTP 200 (%s, %.2fs) — "
                                            "switching to Fast-Poll %ds and backing off %.0fs",
                                            device_name,
                                            device_info["host"],
                                            resp_ct or "unknown",
                                            stream_elapsed,
                                            FAST_POLL_INTERVAL_SECONDS,
                                            wait_seconds,
                                        )
                                    else:
                                        slot_busy_backoff = SLOT_BUSY_RETRY_MIN_SECONDS
                                        if events_in_session > 0 or stream_elapsed >= 10.0:
                                            backoff = 3.0
                                        st["reconnects"] = int(st.get("reconnects") or 0) + 1
                        finally:
                            await stream_cm.__aexit__(None, None, None)
                finally:
                    self._active_clients.pop(device_id, None)
            except asyncio.CancelledError:
                st["state"] = "stopped"
                raise
            except Exception as e:
                if st.get("state") != "slot_busy":
                    st["state"] = "reconnecting"
                st["last_error"] = str(e)[:200]
                st["reconnects"] = int(st.get("reconnects") or 0) + 1
                logger.debug("AlertStream %s disconnected: %s (retry in %.0fs)", device_name, e, wait_seconds)

            if stop_event.is_set():
                break
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=wait_seconds)
                break
            except asyncio.TimeoutError:
                if st.get("state") != "slot_busy":
                    backoff = min(backoff * 2.0, 60.0)

        st["state"] = "stopped"

    async def _sync_device_tasks(self, stop_event: asyncio.Event):
        from app.services import backup_service

        if backup_service.is_restore_in_progress():
            return
        async with async_session_factory() as db:
            all_active = list((await db.execute(
                select(Device).where(Device.is_active.is_(True)).order_by(Device.name)
            )).scalars().all())

        eligible = [
            d for d in all_active
            if (d.status or "").lower() != "auth_error"
            and not is_no_preemptive_digest_model(d.model)
        ]
        poller_only_devices = [
            d for d in all_active
            if (d.status or "").lower() != "auth_error"
            and is_no_preemptive_digest_model(d.model)
        ]
        auth_err_ids = {d.id for d in all_active if (d.status or "").lower() == "auth_error"}
        poller_only_ids = {d.id for d in poller_only_devices}
        eligible_ids = {d.id for d in eligible}

        # Cancel removed/deactivated/auth_error/poller-only devices
        for did in list(self._tasks.keys()):
            if did not in eligible_ids:
                task = self._tasks.pop(did)
                self._task_cred_fp.pop(did, None)
                if not task.done():
                    task.cancel()
                if did in auth_err_ids and did in self._status:
                    self._status[did]["state"] = "auth_error"
                elif did not in poller_only_ids:
                    self._status.pop(did, None)

        # DS-K1A802AMF-B (GoAhead webs): skip persistent alertStream (sends 0 heartbeats, holds
        # scarce webs worker slots, drops Keep-Alive to 8s, and forces 300s nonce-evicting reconnects);
        # rely cleanly on stateless Poller 60s instead.
        for d in poller_only_devices:
            self._status[d.id] = {
                "device_id": d.id,
                "device_name": d.name,
                "host": d.host,
                "state": "unsupported",
                "mode": "poller",
                "fast_poll_interval": None,
                "events_received": int((self._status.get(d.id) or {}).get("events_received") or 0),
                "last_event_at": (self._status.get(d.id) or {}).get("last_event_at"),
                "last_fast_poll_at": None,
                "last_error": (
                    f"{d.model} (GoAhead webs): dùng Poller 60s ổn định, tránh giữ khe alertStream / "
                    "xoay nonce gây khóa 401"
                ),
                "sub_status_code": "websPollerOnly",
                "next_retry_seconds": None,
                "reconnects": 0,
            }

        # Start missing, finished, or credential-changed tasks (only for non-auth_error active devices, 1 stream per IP:port)
        seen_endpoints: set[tuple[str, int]] = set()
        for d in eligible:
            endpoint = ((d.host or "").strip(), int(d.port or 80))
            if endpoint in seen_endpoints:
                continue
            seen_endpoints.add(endpoint)
            plain_pw = decrypt_secret(d.password)
            cur_fp = (endpoint[0], endpoint[1], bool(d.use_https), credential_fingerprint(d.username or "", plain_pw))
            existing = self._tasks.get(d.id)
            if existing is not None and not existing.done() and self._task_cred_fp.get(d.id) != cur_fp:
                existing.cancel()
                existing = None
            if existing is None or existing.done():
                info = {
                    "id": d.id,
                    "name": d.name,
                    "host": d.host,
                    "port": d.port,
                    "username": d.username,
                    "password": plain_pw,
                    "use_https": d.use_https,
                }
                self._task_cred_fp[d.id] = cur_fp
                self._tasks[d.id] = asyncio.create_task(self._stream_device(info, stop_event))

    async def stop(self) -> None:
        """Gracefully close all active httpx alertStream clients (sending TCP FIN) and cancel tasks."""
        self._running = False
        if self._stop_event is not None:
            self._stop_event.set()

        clients = list(self._active_clients.values())
        self._active_clients.clear()
        close_coros = []
        for client in clients:
            aclose = getattr(client, "aclose", None)
            if callable(aclose):
                close_coros.append(aclose())
        if close_coros:
            try:
                await asyncio.wait_for(asyncio.gather(*close_coros, return_exceptions=True), timeout=3.0)
            except asyncio.TimeoutError:
                pass

        tasks = list(self._tasks.values())
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            try:
                await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=3.0)
            except asyncio.TimeoutError:
                pass
        self._tasks.clear()
        self._task_cred_fp.clear()

    async def run(self, stop_event: asyncio.Event):
        self._running = True
        self._stop_event = stop_event
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=3.0)
            return
        except asyncio.TimeoutError:
            pass

        try:
            while not stop_event.is_set():
                try:
                    await self._sync_device_tasks(stop_event)
                except Exception as e:
                    logger.warning("AlertStream sync devices failed: %s", e)
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=60.0)
                except asyncio.TimeoutError:
                    pass
        finally:
            await self.stop()


alert_stream_manager = AlertStreamManager()

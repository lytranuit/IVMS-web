import asyncio
import hashlib
import json
import logging
import re
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import httpx

from app.adapters.base import DeviceAdapter, DeviceEvent
from app.adapters.event_json import load_event_json
from app.adapters.device_connection_manager import (
    PRIORITY_INTERACTIVE,
    device_connection_manager,
    is_goahead_webs_server,
    is_no_preemptive_digest_model,
)
from app.core.config import settings
from app.core.security import decrypt_secret

logger = logging.getLogger("hik-access")


class HikvisionAuthError(RuntimeError):
    """Raised when a Hikvision device returns HTTP 401 (bad credentials or locked account)."""

    def __init__(self, message: str = "HTTP 401", status_code: int = 401):
        super().__init__(message)
        self.status_code = status_code


def _parse_device_attr(device: Any, name: str, default: Any = None) -> Any:
    if device is None:
        return default
    if isinstance(device, dict):
        return device.get(name, default)
    return getattr(device, name, default)


def _parse_xml_info(text: str) -> dict:
    info: dict = {}
    try:
        root = ET.fromstring(text)
        for child in root:
            tag = child.tag.split("}")[-1] if "}" in child.tag else child.tag
            info[tag] = (child.text or "").strip()
    except Exception:
        pass
    return info


def _extract_max_results(text: str, default: int) -> int:
    """Extract maxResults @max from Hikvision capabilities JSON or XML."""
    if not text:
        return default
    m = re.search(r'"maxResults"\s*:\s*\{[^{}]*?"@max"\s*:\s*(\d+)', text, re.S)
    if m:
        try:
            return max(1, int(m.group(1)))
        except ValueError:
            pass
    m = re.search(r'maxResults[^>]*\bmax="(\d+)"', text)
    if m:
        try:
            return max(1, int(m.group(1)))
        except ValueError:
            pass
    return default


def _is_ok_response(status: int, text: str) -> bool:
    if status != 200:
        return False
    if re.search(r'"statusCode"\s*:\s*["\']?[2-9]', text):
        return False
    if re.search(r"<statusCode>\s*[2-9]", text):
        return False
    if "notSupport" in text:
        return False
    return True


def _is_device_busy_response(status: int, text: str) -> bool:
    """Return True when Hikvision ISAPI indicates transient deviceBusy (statusCode=2)."""
    raw = text or ""
    low = raw.lower()
    if "devicebusy" in low or "device busy" in low:
        return True
    if status == 503:
        return True
    if status in (200, 400):
        if re.search(r'"statuscode"\s*:\s*["\']?2\b', low):
            return True
        if re.search(r"<statuscode>\s*2\s*</statuscode>", low):
            return True
    return False


def _is_employee_already_exist_response(status: int, text: str) -> bool:
    """Return True when UserInfo/Record fails because employeeNo already exists on device."""
    if status not in (200, 400, 409):
        return False
    raw = text or ""
    low = raw.lower()
    if "employeenoalreadyexist" in low:
        return True
    if re.search(r'"errorcode"\s*:\s*["\']?1610637344\b', low):
        return True
    if re.search(r"<errorcode>\s*1610637344\s*</errorcode>", low):
        return True
    return False


def _is_card_check_employee_error(status: int, text: str) -> bool:
    """Return True when CardInfo SetUp/Record/Modify fails with checkEmployeeNo (1610612759)."""
    if status not in (200, 400, 409):
        return False
    low = (text or "").lower()
    if "checkemployeeno" in low:
        return True
    if re.search(r'"errorcode"\s*:\s*["\']?1610612759\b', low):
        return True
    if re.search(r"<errorcode>\s*1610612759\s*</errorcode>", low):
        return True
    return False


def _is_card_belong_to_other_error(status: int, text: str) -> bool:
    """Return True when CardInfo fails because cardNo already belongs to another employeeNo."""
    if status not in (200, 400, 409):
        return False
    low = (text or "").lower()
    return "cardnobelongtoother" in low or "belongtoother" in low


def parse_hikvision_auth_error_detail(raw_body: str | bytes | None) -> dict[str, Any]:
    """Parse Hikvision HTTP 401 XML/JSON body (<userCheck> / <ResponseStatus>) into structured fields.

    Extracts lockStatus, retryLoginTime, unlockTime, statusValue, statusString, subStatusCode
    so operators and circuit-breaker logic can distinguish:
    - Hardware account lockout (lockStatus=lock / unlockTime>0)
    - Wrong password rejection (retryLoginTime present)
    - Transient / session / nonce 401 (no lockStatus, no retryLoginTime)
    """
    if not raw_body:
        return {}
    text = raw_body.decode("utf-8", errors="replace").strip() if isinstance(raw_body, (bytes, bytearray)) else str(raw_body).strip()
    if not text:
        return {}
    if text.startswith("HTTP 401:"):
        text = text[len("HTTP 401:"):].strip()

    fields: dict[str, str] = {}
    json_idx = text.find("{")
    xml_idx = text.find("<")
    if json_idx >= 0 and (xml_idx < 0 or json_idx < xml_idx):
        try:
            obj = json.loads(text[json_idx:])
            if isinstance(obj, dict):
                node = obj.get("userCheck") if isinstance(obj.get("userCheck"), dict) else obj
                for k, v in node.items():
                    if v is not None and not isinstance(v, (dict, list)):
                        fields[str(k)] = str(v).strip()
        except Exception:
            pass
    elif xml_idx >= 0:
        xml_text = text[xml_idx:]
        try:
            root = ET.fromstring(xml_text)
            for elem in root.iter():
                tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
                if elem.text and elem.text.strip():
                    fields[tag] = elem.text.strip()
        except Exception:
            for tag in ("statusValue", "statusString", "subStatusCode", "lockStatus", "retryLoginTime", "unlockTime", "isActivated"):
                m = re.search(rf"<{tag}>\s*([^<]+?)\s*</{tag}>", xml_text, re.I)
                if m:
                    fields[tag] = m.group(1).strip()

    def _int_or_none(val: Any) -> int | None:
        if val is None or val == "":
            return None
        try:
            return int(str(val).strip())
        except (TypeError, ValueError):
            return None

    lock_status = (fields.get("lockStatus") or "").strip().lower()
    retry_login_time = _int_or_none(fields.get("retryLoginTime"))
    unlock_time = _int_or_none(fields.get("unlockTime"))
    sub_status = (fields.get("subStatusCode") or "").strip()
    status_string = (fields.get("statusString") or "").strip()
    is_locked = lock_status in ("lock", "locked", "true", "1") or (unlock_time is not None and unlock_time > 0)

    out: dict[str, Any] = {}
    if lock_status:
        out["lock_status"] = lock_status
    if retry_login_time is not None:
        out["retry_login_time"] = retry_login_time
    if unlock_time is not None:
        out["unlock_time"] = unlock_time
    if sub_status:
        out["sub_status_code"] = sub_status
    if status_string:
        out["status_string"] = status_string
    if is_locked:
        out["is_locked"] = True
    return out


def format_hikvision_auth_error(
    raw_body: str | bytes | None = None,
    *,
    verified_before: bool = False,
    cooldown_seconds: float | None = None,
    default_message: str | None = None,
) -> str:
    """Build a clear diagnostic Vietnamese error string from a Hikvision HTTP 401 body."""
    detail = parse_hikvision_auth_error_detail(raw_body)
    cd_note = ""
    if verified_before and cooldown_seconds is not None and cooldown_seconds > 0:
        mins = max(1, int(round(cooldown_seconds / 60.0)))
        cd_note = f"; tự thử lại an toàn 1 lần sau {mins} phút"

    if detail.get("is_locked"):
        unlock_s = detail.get("unlock_time")
        if unlock_s and unlock_s > 0:
            unlock_mins = max(1, int(round(unlock_s / 60.0)))
            return (
                f"HTTP 401 — Tài khoản thiết bị đang bị KHÓA tạm thời "
                f"(lockStatus={detail.get('lock_status', 'lock')}, mở khóa sau ~{unlock_mins} phút / {unlock_s}s"
                f"{cd_note})"
            )
        return (
            f"HTTP 401 — Tài khoản thiết bị đang bị KHÓA tạm thời "
            f"(lockStatus={detail.get('lock_status', 'lock')}{cd_note})"
        )

    retry_left = detail.get("retry_login_time")
    if retry_left is not None:
        return (
            f"HTTP 401 — Thiết bị từ chối mật khẩu (còn {retry_left} lần thử trước khi khóa tài khoản — "
            f"kiểm tra lại mật khẩu lưu trên máy chủ; Circuit Breaker đã tạm dừng{cd_note})"
        )

    sub = detail.get("sub_status_code")
    if verified_before and cooldown_seconds is not None and cooldown_seconds > 0:
        mins = max(1, int(round(cooldown_seconds / 60.0)))
        extra = f" [{sub}]" if sub else ""
        return (
            f"HTTP 401 — Phiên xác thực bị thiết bị từ chối tạm thời{extra} "
            f"(mật khẩu đã từng xác thực HTTP 200 thành công; tạm nghỉ an toàn {mins} phút rồi tự thử lại 1 lần)"
        )

    base = default_message or (
        "HTTP 401 — Sai mật khẩu hoặc tài khoản đang bị tạm khóa "
        "(Circuit Breaker đã tạm dừng tự động kết nối; sửa mật khẩu hoặc bấm Kiểm tra kết nối để mở lại)"
    )
    if sub and sub not in base:
        return f"{base} [{sub}]"
    return base


def _is_card_already_exist_error(status: int, text: str) -> bool:
    """Return True when CardInfo fails because cardNo already exists (without belongToOther)."""
    if status not in (200, 400, 409):
        return False
    low = (text or "").lower()
    return (
        ("cardnoalreadyexist" in low or "alreadyexist" in low)
        and "belongtoother" not in low
    )


def _should_stop_pagination(
    page: list,
    state: Any,
    total: int,
    position: int,
    page_size: int,
) -> bool:
    """Return True only when ISAPI search pagination is genuinely exhausted.

    Embedded DS-K2604T (uIP/0.9) firmware caps AcsEvent responses at 5 items per page
    even when capabilities report maxResults=30 and responseStatusStrg="MORE".
    Never break early on len(page) < page_size while state == "MORE" or position < total.
    """
    if not page:
        return True
    state_up = str(state or "").strip().upper()
    if state_up in ("OK", "NO MATCH", "NOMATCH"):
        return True
    if total > 0 and position >= total:
        return True
    if not state_up and total == 0 and len(page) < page_size:
        return True
    return False


_LOCK_STATUS_MAP: dict[int, tuple[str, str]] = {
    0: ("locked", "Đang khóa"),
    1: ("unlocked", "Đang mở khóa"),
    2: ("alarm", "Cảnh báo khóa (ngắn mạch)"),
    3: ("alarm", "Cảnh báo khóa (đứt mạch)"),
    4: ("alarm", "Cảnh báo khóa (bất thường)"),
}

_MAGNETIC_STATUS_MAP: dict[int, tuple[str, str]] = {
    0: ("closed", "Cánh đóng"),
    1: ("open", "Cánh mở"),
    2: ("alarm", "Cảnh báo từ (ngắn mạch)"),
    3: ("alarm", "Cảnh báo từ (đứt mạch)"),
    4: ("alarm", "Cảnh báo từ (bất thường)"),
}

_DOOR_MODE_MAP: dict[int, tuple[str, str]] = {
    0: ("normal", "Bình thường"),
    1: ("sleep", "Ngủ"),
    2: ("remain_open", "Luôn mở"),
    3: ("remain_closed", "Luôn đóng"),
    4: ("normal", "Bình thường"),
}


def _coerce_status_array(raw: Any) -> list[int | bool]:
    """Normalize a JSON array or comma-separated string of numeric/bool statuses."""
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [s.strip() for s in raw.split(",") if s.strip()]
    elif isinstance(raw, (list, tuple)):
        items = list(raw)
    else:
        items = [raw]
    out: list[int | bool] = []
    for item in items:
        if isinstance(item, bool):
            out.append(item)
        elif isinstance(item, int):
            out.append(item)
        elif isinstance(item, str):
            low = item.strip().lower()
            if low in ("true", "online"):
                out.append(True)
            elif low in ("false", "offline"):
                out.append(False)
            else:
                try:
                    out.append(int(low))
                except ValueError:
                    continue
    return out


def _parse_acs_work_status_xml(text: str) -> dict | None:
    """Parse XML AcsWorkStatus fallback payload into a dict matching JSON keys."""
    if not text or "<" not in text:
        return None
    try:
        root = ET.fromstring(text)
    except Exception:
        return None
    root_tag = root.tag.split("}")[-1] if "}" in root.tag else root.tag
    if root_tag != "AcsWorkStatus":
        found = None
        for el in root.iter():
            t = el.tag.split("}")[-1] if "}" in el.tag else el.tag
            if t == "AcsWorkStatus":
                found = el
                break
        if found is None:
            return None
        root = found

    array_tags = {
        "doorLockStatus",
        "magneticStatus",
        "doorStatus",
        "cardReaderOnlineStatus",
    }
    parsed: dict[str, Any] = {}
    for child in root:
        tag = child.tag.split("}")[-1] if "}" in child.tag else child.tag
        if tag in array_tags:
            if list(child):
                vals = []
                for sub in child:
                    vals.extend(_coerce_status_array((sub.text or "").strip()))
            else:
                vals = _coerce_status_array((child.text or "").strip())
            parsed.setdefault(tag, []).extend(vals)
        elif tag.endswith("List") and tag[:-4] in array_tags:
            base = tag[:-4]
            vals = []
            for sub in child:
                vals.extend(_coerce_status_array((sub.text or "").strip()))
            parsed.setdefault(base, []).extend(vals)
        else:
            txt = (child.text or "").strip()
            if txt:
                parsed[tag] = txt
    return {"AcsWorkStatus": parsed} if parsed else None


def _resolve_reader_online(raw_readers: Any, door_no: int, door_count: int) -> tuple[bool | None, list[int]]:
    """Determine if a door's card reader(s) are online from cardReaderOnlineStatus.

    Supports both real Hikvision ISAPI formats:
      1) 1-based online reader ID list (verified on DS-K2604T [1,3,5,7] & DS-K1T320MFWX [1]):
         Door n uses reader pair {2*n - 1, 2*n} (Door 1 -> {1,2}, Door 2 -> {3,4}, ...).
      2) 0/1 or boolean bitmap of length 2*door_count (8 elements for 4 doors: indices
         2*n-2 and 2*n-1) or length door_count.
    """
    if raw_readers is None:
        return None, []
    vals = _coerce_status_array(raw_readers)
    if not vals:
        return False, []

    is_bitmap = (
        any(isinstance(x, bool) for x in vals)
        or any(x == 0 for x in vals)
        or (
            len(vals) > 1
            and len(set(vals)) < len(vals)
            and all(x in (0, 1) for x in vals)
        )
    )
    if is_bitmap:
        if door_count > 0 and len(vals) >= 2 * door_count:
            i1, i2 = 2 * door_no - 2, 2 * door_no - 1
            online_readers: list[int] = []
            if i1 < len(vals) and bool(vals[i1]):
                online_readers.append(2 * door_no - 1)
            if i2 < len(vals) and bool(vals[i2]):
                online_readers.append(2 * door_no)
            return bool(online_readers), online_readers
        idx = door_no - 1
        if idx < len(vals):
            ok = bool(vals[idx])
            return ok, ([door_no] if ok else [])
        return False, []

    # 1-based online reader IDs (DS-K2604T / DS-K1T320MFWX native JSON format)
    online_ids = {int(x) for x in vals if int(x) >= 1}
    pair = (2 * door_no - 1, 2 * door_no)
    matched = [r for r in pair if r in online_ids]
    return bool(matched), matched


def parse_acs_work_status(payload: dict | None, door_count: int | None = None) -> dict:
    """Normalize Hikvision AcsWorkStatus JSON/XML dict into per-door status records."""
    if not isinstance(payload, dict):
        return {
            "supported": False,
            "doors": [],
            "message": "Dữ liệu AcsWorkStatus không hợp lệ",
            "meta": {},
        }
    node = payload.get("AcsWorkStatus") if isinstance(payload.get("AcsWorkStatus"), dict) else payload
    lock_arr = _coerce_status_array(node.get("doorLockStatus"))
    mag_arr = _coerce_status_array(node.get("magneticStatus"))
    mode_arr = _coerce_status_array(node.get("doorStatus"))
    has_readers = "cardReaderOnlineStatus" in node
    raw_readers = node.get("cardReaderOnlineStatus") if has_readers else None

    array_len = max(len(lock_arr), len(mag_arr), len(mode_arr))
    meta = {
        "power_supply_status": node.get("powerSupplyStatus"),
        "battery_low_voltage": node.get("batteryLowVoltage"),
        "card_num": node.get("cardNum"),
        "net_status": node.get("netStatus"),
        "host_anti_dismantle_status": node.get("hostAntiDismantleStatus"),
    }
    meta = {k: v for k, v in meta.items() if v is not None}

    if array_len == 0:
        return {
            "supported": False,
            "doors": [],
            "message": "Máy chấm công (không có relay cửa)",
            "meta": meta,
        }

    if door_count is not None and int(door_count) > 0:
        count = min(int(door_count), array_len)
    else:
        count = array_len

    doors: list[dict] = []
    for door_no in range(1, count + 1):
        idx = door_no - 1
        raw_lock = int(lock_arr[idx]) if idx < len(lock_arr) and not isinstance(lock_arr[idx], bool) else (
            int(lock_arr[idx]) if idx < len(lock_arr) else None
        )
        raw_mag = int(mag_arr[idx]) if idx < len(mag_arr) else None
        raw_mode = int(mode_arr[idx]) if idx < len(mode_arr) else None

        lock_state, lock_label = _LOCK_STATUS_MAP.get(raw_lock, ("unknown", "Không rõ"))
        mag_state, mag_label = _MAGNETIC_STATUS_MAP.get(raw_mag, ("unknown", "Không rõ"))
        mode_state, mode_label = _DOOR_MODE_MAP.get(raw_mode, ("unknown", "Không rõ"))
        reader_online, online_readers = _resolve_reader_online(raw_readers, door_no, count)

        doors.append({
            "door_no": door_no,
            "lock_state": lock_state,
            "lock_label": lock_label,
            "lock_raw": raw_lock,
            "magnetic_state": mag_state,
            "magnetic_label": mag_label,
            "magnetic_raw": raw_mag,
            "mode_state": mode_state,
            "mode_label": mode_label,
            "mode_raw": raw_mode,
            "reader_online": reader_online,
            "online_readers": online_readers,
            "is_alarm": lock_state == "alarm" or mag_state == "alarm",
        })

    return {
        "supported": True,
        "doors": doors,
        "message": "OK",
        "meta": meta,
    }


class HikvisionAdapter(DeviceAdapter):
    """Per-device Hikvision ISAPI adapter.

    ``device`` can be a Device ORM object/dict with host, port, username, password,
    use_https and serial attributes. When omitted, legacy ``settings.device_*`` values
    are used so existing single-device code paths keep working.
    """

    def __init__(
        self,
        device: Any = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 8.0,
        priority: int = PRIORITY_INTERACTIVE,
        use_shared_pool: bool | None = None,
    ):
        if device is not None:
            host = _parse_device_attr(device, "host", "") or ""
            port = int(_parse_device_attr(device, "port", 80) or 80)
            username = _parse_device_attr(device, "username", "admin") or "admin"
            password = decrypt_secret(_parse_device_attr(device, "password", "") or "")
            use_https = bool(_parse_device_attr(device, "use_https", False))
            serial = _parse_device_attr(device, "serial", "") or ""
            model = _parse_device_attr(device, "model", "") or ""
        else:
            host = ""
            port = 80
            username = "admin"
            password = ""
            use_https = False
            serial = ""
            model = ""
        scheme = "https" if use_https else "http"
        self.host = host
        self.port = port
        self.base = f"{scheme}://{host}:{port}"
        self._device_username = username
        self._device_password = password
        self.use_https = use_https
        self.serial = serial or ""
        self.model = str(model or "").strip()
        self.transport = transport
        self.timeout = timeout
        self.priority = int(priority)
        self._use_shared_runtime: bool = (
            (transport is None and bool(host))
            if use_shared_pool is None
            else (bool(use_shared_pool) and bool(host))
        )
        self._caps_cache: dict[str, Any] = {}
        self.last_status_code: int | None = None
        self.last_error: str | None = None
        self.last_401_body: str = ""
        self.last_401_detail: dict[str, Any] = {}
        self.auth_failed: bool = False
        self._has_authenticated_ok: bool = False
        self._no_preemptive_digest: bool = is_no_preemptive_digest_model(self.model)
        self._cached_challenge: dict[str, str] | None = None
        self._digest_nc: int = 0
        self._local_digest_auth: httpx.DigestAuth | None = None
        self._nonce_retry_delay: float = 0.2
        self._busy_retry_delays: tuple[float, ...] = (0.4, 0.8, 1.5, 2.5)
        self._fp_pacing_delay: float = 0.25
        self._post_write_fp_delay: float = 0.15
        self._last_write_monotonic: float = 0.0
        self._last_fp_monotonic: float = 0.0
        self._fp_setup_unsupported: bool = False
        self._prefer_single_write: bool = False
        self._fp_needs_card_reader: bool = False
        self._online_readers_cache: set[int] | None = None
        self._online_readers_checked: bool = False
        if self._use_shared_runtime:
            st = device_connection_manager.get_state(self.host, self.port, self.use_https)
            st.ensure_credentials(self._device_username, self._device_password)
            if self._no_preemptive_digest:
                st.mark_server_fingerprint(model=self.model)
            self._no_preemptive_digest = self._no_preemptive_digest or st.no_preemptive_digest
            self._has_authenticated_ok = st.has_authenticated_ok
            if not self._no_preemptive_digest:
                self._cached_challenge = dict(st.cached_challenge) if st.cached_challenge else None
                self._digest_nc = st.digest_nc
            self._prefer_single_write = st.prefer_single_write

    def _get_shared_state(self):
        if not self._use_shared_runtime:
            return None
        st = device_connection_manager.get_state(self.host, self.port, self.use_https)
        st.ensure_credentials(self._device_username, self._device_password)
        return st

    def _sync_state_to_shared(self, *, auth_failed: bool = False) -> None:
        st = self._get_shared_state()
        if st is None:
            return
        if self._no_preemptive_digest:
            st.no_preemptive_digest = True
        if auth_failed:
            st.clear_auth_cache()
            st.has_authenticated_ok = False
            return
        st.has_authenticated_ok = self._has_authenticated_ok
        if self._has_authenticated_ok and st.cred_fp:
            st.verified_cred_fp = st.cred_fp
            st.persisted_lock_recovery_fp = ""
            st.auth_cooldown_until_mono = None
            st.auth_cooldown_attempts = 0
        if self._no_preemptive_digest:
            st.clear_auth_cache()
        else:
            st.cached_challenge = dict(self._cached_challenge) if self._cached_challenge else None
            st.digest_nc = self._digest_nc
        st.prefer_single_write = self._prefer_single_write

    def _note_response_server_header(self, server_header: str | None) -> None:
        srv = (server_header or "").strip()
        if not srv:
            return
        st = self._get_shared_state()
        if st is not None:
            if st.mark_server_fingerprint(model=self.model, server_header=srv):
                self._no_preemptive_digest = True
                self._cached_challenge = None
                self._digest_nc = 0
                self._local_digest_auth = None
        elif is_goahead_webs_server(srv):
            self._no_preemptive_digest = True
            self._cached_challenge = None
            self._digest_nc = 0
            self._local_digest_auth = None

    def _get_digest_auth(self, *, fresh: bool = False) -> httpx.DigestAuth:
        if self._no_preemptive_digest:
            self._local_digest_auth = None
            st = self._get_shared_state()
            if st is not None:
                st.clear_auth_cache()
            return httpx.DigestAuth(self._device_username, self._device_password)
        st = self._get_shared_state()
        if st is not None:
            if fresh:
                st.digest_auth = httpx.DigestAuth(self._device_username, self._device_password)
                st.digest_auth_last_used_mono = time.monotonic()
                return st.digest_auth
            return st.get_or_create_digest_auth(self._device_username, self._device_password)
        if fresh or self._local_digest_auth is None:
            self._local_digest_auth = httpx.DigestAuth(self._device_username, self._device_password)
        return self._local_digest_auth

    def _clear_digest_auth(self) -> None:
        self._local_digest_auth = None
        st = self._get_shared_state()
        if st is not None:
            st.clear_auth_cache()

    def __repr__(self) -> str:
        # Never expose credentials in repr/logs
        return f"HikvisionAdapter(host={self.host!r}, port={self.port!r})"

    @staticmethod
    def _parse_digest_challenge(header_val: str) -> dict[str, str]:
        """Parse key=value pairs from a WWW-Authenticate: Digest header."""
        val = (header_val or "").strip()
        if not val.lower().startswith("digest "):
            return {}
        params: dict[str, str] = {}
        for m in re.finditer(r'([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', val[7:]):
            params[m.group(1).lower()] = m.group(2) if m.group(2) is not None else m.group(3)
        return params

    @staticmethod
    def _is_stale_challenge(challenge: dict[str, str] | None) -> bool:
        return bool(challenge and (challenge.get("stale") or "").strip().lower() == "true")

    def _build_digest_header(
        self,
        method: str,
        uri: str,
        challenge: dict[str, str],
        nc_int: int = 1,
    ) -> str:
        """Build an RFC 2617 MD5/SHA-256 Digest Authorization header."""
        realm = challenge.get("realm", "")
        nonce = challenge.get("nonce", "")
        qop_raw = challenge.get("qop", "")
        opaque = challenge.get("opaque", "")
        algorithm = (challenge.get("algorithm") or "MD5").upper()

        def _h(s: str) -> str:
            if algorithm.startswith("SHA-256"):
                return hashlib.sha256(s.encode("utf-8")).hexdigest()
            return hashlib.md5(s.encode("utf-8")).hexdigest()

        ha1 = _h(f"{self._device_username}:{realm}:{self._device_password}")
        ha2 = _h(f"{method.upper()}:{uri}")
        qops = [q.strip() for q in qop_raw.split(",") if q.strip()]
        if "auth" in qops:
            nc = f"{max(1, int(nc_int)):08x}"
            cnonce = uuid.uuid4().hex[:16]
            resp = _h(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
            parts = [
                f'username="{self._device_username}"',
                f'realm="{realm}"',
                f'nonce="{nonce}"',
                f'uri="{uri}"',
                f'qop=auth',
                f'nc={nc}',
                f'cnonce="{cnonce}"',
                f'response="{resp}"',
            ]
        else:
            resp = _h(f"{ha1}:{nonce}:{ha2}")
            parts = [
                f'username="{self._device_username}"',
                f'realm="{realm}"',
                f'nonce="{nonce}"',
                f'uri="{uri}"',
                f'response="{resp}"',
            ]
        if opaque:
            parts.append(f'opaque="{opaque}"')
        return "Digest " + ", ".join(parts)

    async def _raw_http_exchange(
        self,
        method: str,
        path: str,
        body_bytes: bytes,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, dict[str, str], bytes]:
        """Send an HTTP/1.1 request in a single TCP write so uIP/0.9 controllers never drop/reset the body."""
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port),
            timeout=timeout,
        )
        try:
            host_hdr = self.host if self.port == 80 else f"{self.host}:{self.port}"
            req_lines = [
                f"{method.upper()} {path} HTTP/1.1",
                f"Host: {host_hdr}",
                "Accept: */*",
                "Connection: close",
            ]
            seen_lower = {"host", "accept", "connection", "content-length"}
            for k, v in (headers or {}).items():
                if k.lower() in seen_lower:
                    continue
                req_lines.append(f"{k}: {v}")
                seen_lower.add(k.lower())
            if body_bytes or method.upper() in ("POST", "PUT", "PATCH"):
                req_lines.append(f"Content-Length: {len(body_bytes)}")
            raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body_bytes
            writer.write(raw_req)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 65536:
                    break
            head_raw, _, body_buf = buf.partition(b"\r\n\r\n")
            lines = head_raw.decode("latin-1", errors="replace").split("\r\n")
            status_code = 0
            if lines:
                m_st = re.match(r"HTTP/\d+\.\d+\s+(\d+)", lines[0])
                if m_st:
                    status_code = int(m_st.group(1))
            resp_headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp_headers[k.strip().lower()] = v.strip()

            cl_raw = resp_headers.get("content-length")
            if cl_raw is not None and cl_raw.isdigit():
                target_len = int(cl_raw)
                while len(body_buf) < target_len:
                    need = target_len - len(body_buf)
                    chunk = await asyncio.wait_for(reader.read(min(need, 16384)), timeout=timeout)
                    if not chunk:
                        break
                    body_buf += chunk
                body_buf = body_buf[:target_len]
            elif "chunked" in (resp_headers.get("transfer-encoding") or "").lower():
                while b"\r\n0\r\n\r\n" not in body_buf:
                    chunk = await asyncio.wait_for(reader.read(8192), timeout=timeout)
                    if not chunk:
                        break
                    body_buf += chunk
                decoded = bytearray()
                pos = 0
                while pos < len(body_buf):
                    rn = body_buf.find(b"\r\n", pos)
                    if rn < 0:
                        break
                    size_hex = body_buf[pos:rn].split(b";", 1)[0].strip()
                    try:
                        csize = int(size_hex, 16)
                    except ValueError:
                        break
                    pos = rn + 2
                    if csize == 0:
                        break
                    decoded.extend(body_buf[pos:pos + csize])
                    pos += csize + 2
                body_buf = bytes(decoded)
            else:
                while True:
                    chunk = await asyncio.wait_for(reader.read(8192), timeout=timeout)
                    if not chunk:
                        break
                    body_buf += chunk

            return status_code, resp_headers, body_buf
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _request_single_write(
        self,
        method: str,
        path: str,
        body_bytes: bytes,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, str]:
        async with device_connection_manager.acquire_device_slot(
            self.host, self.port, priority=self.priority
        ):
            return await self._request_single_write_unlocked(method, path, body_bytes, headers, timeout)

    async def _request_single_write_unlocked(
        self,
        method: str,
        path: str,
        body_bytes: bytes,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, str]:
        """Digest-authenticated HTTP/1.1 request sending headers+body in a single TCP write.

        Reuses the cached Digest challenge (`nc += 1`) to cut TCP round-trips by 50% on uIP/0.9
        controllers and safely retries stale/evicted nonces (up to 2 retries) ONLY when this
        adapter has already authenticated successfully or the device explicitly returns `stale=true`.
        """
        pending_challenge: dict[str, str] | None = None
        used_cached = False
        last_text = ""

        # Fast path: reuse cached Digest challenge in 1 single TCP write (NEVER on GoAhead webs / DS-K1A802)
        if self._cached_challenge is not None and not self._no_preemptive_digest:
            used_cached = True
            next_nc = self._digest_nc + 1
            auth_headers = dict(headers or {})
            auth_headers["Authorization"] = self._build_digest_header(
                method, path, self._cached_challenge, nc_int=next_nc
            )
            st_c, hdrs_c, resp_c = await self._raw_http_exchange(method, path, body_bytes, auth_headers, timeout)
            self._note_response_server_header(hdrs_c.get("server"))
            text_c = resp_c.decode("utf-8", errors="replace")
            if st_c != 401:
                self._digest_nc = next_nc
                self._has_authenticated_ok = True
                self.last_status_code = st_c
                self.last_error = None
                self._sync_state_to_shared()
                if 100 <= st_c < 500:
                    device_connection_manager.record_success(self.host, self.port, self.use_https)
                return st_c, text_c
            # Cached nonce expired or was evicted from uIP/0.9 nonce table
            self._cached_challenge = None
            self._digest_nc = 0
            last_text = text_c
            pending_challenge = self._parse_digest_challenge(hdrs_c.get("www-authenticate", "")) or None

        # Fresh-challenge path + strict circuit-breaker-guarded nonce retries:
        # - If never authenticated OK and not stale=true -> 0 retries (fail fast on bad password)
        # - If already authenticated OK (or stale=true) -> up to 2 fresh-nonce retries
        max_fresh_attempts = 2 if used_cached else 3
        for attempt in range(max_fresh_attempts):
            if attempt > 0:
                if self._nonce_retry_delay > 0:
                    await asyncio.sleep(self._nonce_retry_delay)
            elif used_cached and pending_challenge is None and self._nonce_retry_delay > 0:
                await asyncio.sleep(self._nonce_retry_delay)

            challenge = pending_challenge
            pending_challenge = None
            if not challenge:
                probe_headers = dict(headers or {})
                st1, hdrs1, resp1 = await self._raw_http_exchange(method, path, b"", probe_headers, timeout)
                self._note_response_server_header(hdrs1.get("server"))
                text1 = resp1.decode("utf-8", errors="replace")
                if st1 != 401:
                    self._has_authenticated_ok = True
                    self.last_status_code = st1
                    self.last_error = None
                    self._sync_state_to_shared()
                    if 100 <= st1 < 500:
                        device_connection_manager.record_success(self.host, self.port, self.use_https)
                    return st1, text1
                challenge = self._parse_digest_challenge(hdrs1.get("www-authenticate", ""))
                if not challenge:
                    last_text = text1
                    detail_1 = parse_hikvision_auth_error_detail(text1)
                    if (
                        self._has_authenticated_ok
                        and attempt + 1 < max_fresh_attempts
                        and not detail_1.get("is_locked")
                        and detail_1.get("retry_login_time") is None
                    ):
                        continue
                    self.auth_failed = True
                    self.last_status_code = 401
                    self.last_401_body = text1 or ""
                    self.last_401_detail = detail_1
                    self.last_error = f"HTTP 401: {text1[:400]}"
                    self._sync_state_to_shared(auth_failed=True)
                    return 401, text1

            auth_headers = dict(headers or {})
            auth_headers["Authorization"] = self._build_digest_header(method, path, challenge, nc_int=1)
            st2, hdrs2, resp2 = await self._raw_http_exchange(method, path, body_bytes, auth_headers, timeout)
            self._note_response_server_header(hdrs2.get("server"))
            text2 = resp2.decode("utf-8", errors="replace")
            if st2 != 401:
                if not self._no_preemptive_digest:
                    self._cached_challenge = challenge
                    self._digest_nc = 1
                else:
                    self._cached_challenge = None
                    self._digest_nc = 0
                self._has_authenticated_ok = True
                self.last_status_code = st2
                self.last_error = None
                self._sync_state_to_shared()
                if 100 <= st2 < 500:
                    device_connection_manager.record_success(self.host, self.port, self.use_https)
                return st2, text2

            last_text = text2
            detail_2 = parse_hikvision_auth_error_detail(text2)
            next_ch = self._parse_digest_challenge(hdrs2.get("www-authenticate", ""))
            is_stale = self._is_stale_challenge(next_ch)
            # Strict Circuit Breaker: never retry locked/wrong credentials
            if (
                detail_2.get("is_locked")
                or detail_2.get("retry_login_time") is not None
                or (not self._has_authenticated_ok and not is_stale)
            ):
                self.auth_failed = True
                self.last_status_code = 401
                self.last_401_body = text2 or ""
                self.last_401_detail = detail_2
                self.last_error = f"HTTP 401: {text2[:400]}"
                self._sync_state_to_shared(auth_failed=True)
                return 401, text2
            if next_ch:
                pending_challenge = next_ch

        self.auth_failed = True
        self.last_status_code = 401
        self.last_401_body = last_text or ""
        self.last_401_detail = parse_hikvision_auth_error_detail(self.last_401_body)
        self.last_error = f"HTTP 401: {last_text[:400]}"
        self._sync_state_to_shared(auth_failed=True)
        return 401, last_text

    async def _request(self, method: str, path: str, **kwargs) -> tuple[int, str]:
        # Circuit breaker: once HTTP 401 is observed on this adapter, refuse further calls
        # so we never trigger DS-K2604T 30-minute account lockouts.
        if self.auth_failed:
            self.last_status_code = 401
            self.last_error = "HTTP 401 (circuit breaker active)"
            return 401, "HTTP 401 (circuit breaker active)"
        body = kwargs.pop("content", None)
        headers = dict(kwargs.pop("headers", {}) or {})
        json_body = kwargs.pop("json", None)
        files = kwargs.pop("files", None)
        data = kwargs.pop("data", None)
        timeout = kwargs.pop("timeout", self.timeout)
        allow_auth_retry = bool(kwargs.pop("allow_auth_retry", True))

        can_single_write = (
            self.transport is None
            and not self.use_https
            and files is None
            and data is None
            and bool(self.host)
        )

        def _serialize_body() -> tuple[bytes, dict[str, str]]:
            h = dict(headers)
            if json_body is not None:
                h.setdefault("Content-Type", "application/json")
                return json.dumps(json_body).encode("utf-8"), h
            if isinstance(body, dict):
                h.setdefault("Content-Type", "application/json")
                return json.dumps(body).encode("utf-8"), h
            if isinstance(body, str):
                return body.encode("utf-8"), h
            if isinstance(body, (bytes, bytearray)):
                return bytes(body), h
            return b"", h

        async with device_connection_manager.acquire_device_slot(
            self.host, self.port, priority=self.priority
        ):
            if can_single_write and self._prefer_single_write and (json_body is not None or body is not None):
                b_bytes, b_hdrs = _serialize_body()
                return await self._request_single_write_unlocked(method, path, b_bytes, b_hdrs, timeout)

            url = f"{self.base}{path}"
            use_pooled_client = self._use_shared_runtime and self.transport is None

            async def _execute_with_client(client: httpx.AsyncClient) -> httpx.Response:
                req_timeout = httpx.Timeout(
                    connect=min(5.0, max(2.0, float(timeout))),
                    read=float(timeout),
                    write=max(6.0, float(timeout)),
                    pool=max(6.0, float(timeout)),
                )

                async def send(active_client: httpx.AsyncClient, digest_auth: httpx.DigestAuth):
                    if files is not None:
                        return await active_client.request(
                            method, url, files=files, data=data, headers=headers,
                            auth=digest_auth, timeout=req_timeout,
                        )
                    if json_body is not None or isinstance(body, dict):
                        raw_bytes, raw_hdrs = _serialize_body()
                        return await active_client.request(
                            method, url, content=raw_bytes, headers=raw_hdrs,
                            auth=digest_auth, timeout=req_timeout,
                        )
                    return await active_client.request(
                        method, url, content=body, headers=headers,
                        auth=digest_auth, timeout=req_timeout,
                    )

                auth_obj = self._get_digest_auth(fresh=not allow_auth_retry)
                used_cached_digest = bool(getattr(auth_obj, "_last_challenge", None))
                resp = await send(client, auth_obj)
                self._note_response_server_header(resp.headers.get("server"))
                if resp.status_code != 401:
                    if self._no_preemptive_digest:
                        self._clear_digest_auth()
                    else:
                        st_ok = self._get_shared_state()
                        if st_ok is not None:
                            st_ok.digest_auth_last_used_mono = time.monotonic()
                    return resp
                if not allow_auth_retry:
                    self._clear_digest_auth()
                    return resp
                detail_401 = parse_hikvision_auth_error_detail(resp.text)
                # Never retry if device explicitly reports hardware lockout or wrong-password retry countdown!
                if detail_401.get("is_locked") or detail_401.get("retry_login_time") is not None:
                    self._clear_digest_auth()
                    return resp
                resp_ch = self._parse_digest_challenge(resp.headers.get("www-authenticate", ""))
                # Strict 401 Circuit Breaker: on a brand-new uncached attempt that was never
                # authenticated OK and is not stale=true, fail fast with 0 retries!
                if not self._has_authenticated_ok and not self._is_stale_challenge(resp_ch) and not used_cached_digest:
                    self._clear_digest_auth()
                    return resp
                # Previously authenticated session, cached stale nonce (e.g. DS-K1A802AMF-B returning
                # 401 with stale="false" on expired nonce), or explicit stale=true: allow bounded fresh retries
                # while still holding the exclusive per-device slot so AlertStream cannot contend.
                active_client = client
                for _ in range(2):
                    if self._nonce_retry_delay > 0:
                        await asyncio.sleep(self._nonce_retry_delay)
                    if use_pooled_client:
                        # Recycle pooled Keep-Alive socket so embedded webs server negotiates a clean nonce
                        await device_connection_manager.close_endpoint_client(
                            self.host, self.port, self.use_https
                        )
                        active_client = device_connection_manager.get_http_client(
                            self.host, self.port, self.use_https, default_timeout=self.timeout
                        )
                    resp = await send(active_client, self._get_digest_auth(fresh=True))
                    self._note_response_server_header(resp.headers.get("server"))
                    if resp.status_code != 401:
                        if self._no_preemptive_digest:
                            self._clear_digest_auth()
                        else:
                            st_ok = self._get_shared_state()
                            if st_ok is not None:
                                st_ok.digest_auth_last_used_mono = time.monotonic()
                        return resp
                    retry_detail = parse_hikvision_auth_error_detail(resp.text)
                    if retry_detail.get("is_locked") or retry_detail.get("retry_login_time") is not None:
                        break
                self._clear_digest_auth()
                return resp

            try:
                if use_pooled_client:
                    try:
                        client = device_connection_manager.get_http_client(
                            self.host, self.port, self.use_https, default_timeout=self.timeout
                        )
                        r = await _execute_with_client(client)
                    except (httpx.ReadError, httpx.RemoteProtocolError):
                        # Stale Keep-Alive socket closed by embedded server idle timer -> recycle once cleanly
                        await device_connection_manager.close_endpoint_client(
                            self.host, self.port, self.use_https
                        )
                        client = device_connection_manager.get_http_client(
                            self.host, self.port, self.use_https, default_timeout=self.timeout
                        )
                        r = await _execute_with_client(client)
                else:
                    client_kwargs: dict[str, Any] = {"verify": False, "timeout": timeout}
                    if self.transport is not None:
                        client_kwargs["transport"] = self.transport
                    async with httpx.AsyncClient(**client_kwargs) as client:
                        r = await _execute_with_client(client)

                if r.status_code == 401:
                    self.auth_failed = True
                    self.last_status_code = 401
                    self.last_401_body = r.text or ""
                    self.last_401_detail = parse_hikvision_auth_error_detail(self.last_401_body)
                    self.last_error = f"HTTP 401: {r.text[:400]}"
                    self._sync_state_to_shared(auth_failed=True)
                    logger.warning(
                        "ISAPI HTTP 401 on %s %s %s (detail=%s)",
                        self.host, method, path, self.last_401_detail or r.text[:160],
                    )
                    return 401, r.text
                self._has_authenticated_ok = True
                self._sync_state_to_shared()
                if r.status_code != 401 and "badJsonContent" in r.text and "no message body" in r.text:
                    if can_single_write and (json_body is not None or body is not None):
                        self._prefer_single_write = True
                        self._sync_state_to_shared()
                        b_bytes, b_hdrs = _serialize_body()
                        return await self._request_single_write_unlocked(method, path, b_bytes, b_hdrs, timeout)
                    if use_pooled_client:
                        client = device_connection_manager.get_http_client(
                            self.host, self.port, self.use_https, default_timeout=self.timeout
                        )
                        r = await _execute_with_client(client)
                    else:
                        client_kwargs = {"verify": False, "timeout": timeout}
                        if self.transport is not None:
                            client_kwargs["transport"] = self.transport
                        async with httpx.AsyncClient(**client_kwargs) as client:
                            r = await _execute_with_client(client)
                    if r.status_code == 401:
                        self.auth_failed = True
                        self.last_status_code = 401
                        self.last_401_body = r.text or ""
                        self.last_401_detail = parse_hikvision_auth_error_detail(self.last_401_body)
                        self.last_error = f"HTTP 401: {r.text[:400]}"
                        self._sync_state_to_shared(auth_failed=True)
                        return 401, r.text
                self.last_status_code = r.status_code
                if 100 <= r.status_code < 500:
                    device_connection_manager.record_success(self.host, self.port, self.use_https)
                return r.status_code, r.text
            except (httpx.ReadError, httpx.RemoteProtocolError):
                if can_single_write and (json_body is not None or body is not None):
                    logger.info("Falling back to single-write HTTP for %s %s %s", self.host, method, path)
                    self._prefer_single_write = True
                    self._sync_state_to_shared()
                    b_bytes, b_hdrs = _serialize_body()
                    return await self._request_single_write_unlocked(method, path, b_bytes, b_hdrs, timeout)
                raise

    @staticmethod
    def _is_device_busy_response(status: int, text: str) -> bool:
        return _is_device_busy_response(status, text)

    @staticmethod
    def _is_employee_already_exist_response(status: int, text: str) -> bool:
        return _is_employee_already_exist_response(status, text)

    async def _request_with_busy_retry(self, method: str, path: str, **kwargs) -> tuple[int, str]:
        """Issue an ISAPI request and retry with progressive backoff on transient deviceBusy."""
        status, text = await self._request(method, path, **kwargs)
        if self.auth_failed or not _is_device_busy_response(status, text):
            return status, text
        delays = tuple(self._busy_retry_delays or ())
        total_retries = len(delays)
        for attempt, delay in enumerate(delays, start=1):
            logger.info(
                "Device %s returned deviceBusy on %s %s (retry %d/%d in %.2fs)",
                self.host, method, path, attempt, total_retries, delay,
            )
            if delay > 0:
                await asyncio.sleep(delay)
            status, text = await self._request(method, path, **kwargs)
            if self.auth_failed or not _is_device_busy_response(status, text):
                return status, text
        return status, text

    # Backwards-compatible helper used by older callers
    def _user_info_body(self, employee_number: str, full_name: str = "",
                        card_number: str | None = None,
                        validity_start: str | None = None,
                        validity_end: str | None = None,
                        door_rights: list[int] | None = None,
                        right_plan: dict[int, str] | None = None,
                        plan_template_no: str = "1",
                        pin: str | None = None,
                        gender: str | None = None,
                        user_type: str = "normal") -> dict:
        rights = sorted({int(d) for d in (door_rights or [1]) if int(d) >= 1}) or [1]
        info = {
            "employeeNo": str(employee_number)[:32],
            "name": (full_name or str(employee_number))[:128],
            "userType": user_type or "normal",
            "doorRight": ",".join(str(d) for d in rights),
            "RightPlan": [
                {"doorNo": d, "planTemplateNo": str((right_plan or {}).get(d, plan_template_no) or "1")}
                for d in rights
            ],
            "Valid": {
                "enable": True,
                "beginTime": validity_start or "2024-01-01T00:00:00",
                "endTime": validity_end or "2036-12-31T23:59:59",
                "timeType": "local",
            },
        }
        if card_number:
            info["cardNo"] = str(card_number)
        if pin:
            info["password"] = str(pin)
        if gender in ("male", "female"):
            info["gender"] = gender
        return {"UserInfo": info}

    async def get_device_info(self, *, allow_auth_retry: bool = True) -> dict:
        status, text = await self._request(
            "GET", "/ISAPI/System/deviceInfo", allow_auth_retry=allow_auth_retry
        )
        if status != 200:
            return {
                "online": False,
                "status_code": status,
                "auth_error": status == 401,
                "message": f"HTTP {status}",
                "raw": text[:300],
                "raw_401_body": self.last_401_body if status == 401 else "",
            }
        info = _parse_xml_info(text)
        return {"online": True, "status_code": 200, "auth_error": False, "message": "OK", "info": info, "raw": text}

    async def get_health(self, *, allow_auth_retry: bool = True) -> dict:
        if not self.host:
            return {"online": False, "status_code": None, "auth_error": False, "message": "Device not configured"}
        try:
            res = await self.get_device_info(allow_auth_retry=allow_auth_retry)
            if res.get("online"):
                info = res.get("info", {})
                return {
                    "online": True,
                    "status_code": 200,
                    "auth_error": False,
                    "message": "OK",
                    "model": info.get("model") or "",
                    "serial": info.get("serialNumber") or "",
                    "firmware": info.get("firmwareVersion") or "",
                    "device_type": info.get("deviceType") or "",
                }
            return {
                "online": False,
                "status_code": res.get("status_code"),
                "auth_error": bool(res.get("auth_error")),
                "message": res.get("message", "Offline"),
                "raw_401_body": res.get("raw_401_body") or self.last_401_body,
            }
        except Exception as e:
            return {"online": False, "status_code": None, "auth_error": False, "message": str(e)}

    async def get_door_params(self, door_count: int = 4) -> dict[int, dict[str, str]]:
        """Read-only GET of configured door names via ISAPI (/ISAPI/AccessControl/Door/param/{n})."""
        doors: dict[int, dict[str, str]] = {}
        count = max(1, min(int(door_count or 4), 16))
        for n in range(1, count + 1):
            if self.auth_failed:
                break
            try:
                status, text = await self._request("GET", f"/ISAPI/AccessControl/Door/param/{n}")
                if status == 401:
                    break
                if status == 200 and text:
                    name = ""
                    data = self._safe_json(text)
                    if isinstance(data, dict):
                        node = data.get("DoorParam", data)
                        name = str(node.get("doorName") or "").strip()
                    else:
                        info = _parse_xml_info(text)
                        name = str(info.get("doorName") or "").strip()
                    if name:
                        doors[n] = {"door_name": name}
            except Exception as e:
                logger.debug("get_door_params %s door %d error: %s", self.host, n, e)
        return doors

    async def set_door_name(self, door_no: int, door_name: str) -> dict:
        """Update doorName on device via GET-modify-PUT /ISAPI/AccessControl/Door/param/{door_no}.

        Preserves all existing DoorParam settings (magneticType, openDuration, etc.).
        Respects the 401 circuit breaker and reports unsupported devices cleanly.
        """
        from xml.sax.saxutils import escape as xml_escape

        if self.auth_failed:
            return {"ok": False, "supported": False, "auth_error": True, "message": "HTTP 401: Lỗi xác thực thiết bị"}
        dno = int(door_no)
        clean_name = str(door_name or "").strip()[:64]
        if dno < 1 or not clean_name:
            return {"ok": False, "supported": False, "auth_error": False, "message": "Thông số cửa hoặc tên cửa không hợp lệ"}

        path = f"/ISAPI/AccessControl/Door/param/{dno}"
        try:
            st, text = await self._request("GET", path, timeout=max(self.timeout, 8.0))
        except Exception as e:
            return {"ok": False, "supported": False, "auth_error": bool(self.auth_failed), "message": f"Không đọc được cấu hình cửa: {e}"}

        if st == 401 or self.auth_failed:
            return {"ok": False, "supported": False, "auth_error": True, "message": "HTTP 401: Lỗi xác thực thiết bị"}
        if st in (404, 405, 501) or "notSupport" in (text or ""):
            return {"ok": False, "supported": False, "auth_error": False, "message": f"Thiết bị không hỗ trợ đổi tên cửa qua ISAPI (HTTP {st})"}
        if st != 200 or not text:
            return {"ok": False, "supported": False, "auth_error": False, "message": f"Không đọc được cấu hình cửa (HTTP {st})"}

        data = self._safe_json(text)
        if isinstance(data, dict):
            payload = dict(data)
            if isinstance(payload.get("DoorParam"), dict):
                dp = dict(payload["DoorParam"])
                dp["doorName"] = clean_name
                payload["DoorParam"] = dp
            else:
                payload["doorName"] = clean_name
            put_path = f"{path}?format=json"
            put_content: Any = payload
            put_headers = {"Content-Type": "application/json"}
        else:
            escaped = xml_escape(clean_name)
            if re.search(r"<doorName\b[^>]*>.*?</doorName>", text, flags=re.S | re.I):
                updated_xml = re.sub(
                    r"<doorName\b[^>]*>.*?</doorName>",
                    f"<doorName>{escaped}</doorName>",
                    text,
                    count=1,
                    flags=re.S | re.I,
                )
            elif re.search(r"<doorName\s*/>", text, flags=re.I):
                updated_xml = re.sub(
                    r"<doorName\s*/>",
                    f"<doorName>{escaped}</doorName>",
                    text,
                    count=1,
                    flags=re.I,
                )
            else:
                updated_xml = re.sub(
                    r"(<DoorParam\b[^>]*>)",
                    rf"\1<doorName>{escaped}</doorName>",
                    text,
                    count=1,
                    flags=re.I,
                )
            put_path = path
            put_content = updated_xml
            put_headers = {"Content-Type": "application/xml; charset=utf-8"}

        try:
            pst, ptxt = await self._request(
                "PUT",
                put_path,
                content=put_content,
                headers=put_headers,
                timeout=max(self.timeout, 8.0),
            )
        except Exception as e:
            return {"ok": False, "supported": True, "auth_error": bool(self.auth_failed), "message": f"Lỗi ghi ISAPI: {e}"}

        if pst == 401 or self.auth_failed:
            return {"ok": False, "supported": True, "auth_error": True, "message": "HTTP 401: Lỗi xác thực thiết bị"}
        if pst in (404, 405, 501) or "notSupport" in (ptxt or ""):
            return {"ok": False, "supported": False, "auth_error": False, "message": f"Thiết bị không hỗ trợ ghi tên cửa (HTTP {pst})"}
        if _is_ok_response(pst, ptxt):
            return {"ok": True, "supported": True, "auth_error": False, "message": f"Đã cập nhật doorName='{clean_name}' lên thiết bị"}
        return {"ok": False, "supported": True, "auth_error": False, "message": f"Thiết bị từ chối cập nhật (HTTP {pst}): {(ptxt or '')[:160]}"}

    async def get_door_statuses(self, door_count: int | None = None, timeout: float = 5.0) -> dict:
        """Read-only GET of live door statuses via /ISAPI/AccessControl/AcsWorkStatus.

        Tries JSON (?format=json) first, with XML fallback for firmwares that return XML.
        Remembers XML-only devices in shared runtime state to avoid wasted JSON probes.
        Respects the 401 circuit breaker and never writes to the device.
        """
        if self.auth_failed:
            return {
                "ok": False,
                "supported": False,
                "auth_error": True,
                "doors": [],
                "message": "HTTP 401",
                "meta": {},
            }
        shared_st = self._get_shared_state()
        prefer_xml = bool(shared_st is not None and shared_st.acs_work_status_xml_only)
        status = 0
        text = ""
        payload: dict | None = None

        if not prefer_xml:
            try:
                status, text = await self._request(
                    "GET", "/ISAPI/AccessControl/AcsWorkStatus?format=json", timeout=timeout
                )
            except Exception as e:
                return {
                    "ok": False,
                    "supported": False,
                    "auth_error": bool(self.auth_failed),
                    "doors": [],
                    "message": str(e) or type(e).__name__,
                    "meta": {},
                }

            if status == 401 or self.auth_failed:
                return {
                    "ok": False,
                    "supported": False,
                    "auth_error": True,
                    "doors": [],
                    "message": "HTTP 401",
                    "meta": {},
                }

            if status == 200 and text:
                data = self._safe_json(text)
                if isinstance(data, dict):
                    payload = data
                else:
                    payload = _parse_acs_work_status_xml(text)

        # XML fallback if ?format=json failed or returned unparseable non-JSON (or XML-only cached)
        if payload is None and status != 401 and not self.auth_failed:
            try:
                st_xml, txt_xml = await self._request(
                    "GET", "/ISAPI/AccessControl/AcsWorkStatus", timeout=timeout
                )
            except Exception as e:
                return {
                    "ok": False,
                    "supported": False,
                    "auth_error": bool(self.auth_failed),
                    "doors": [],
                    "message": str(e) or type(e).__name__,
                    "meta": {},
                }
            if st_xml == 401 or self.auth_failed:
                return {
                    "ok": False,
                    "supported": False,
                    "auth_error": True,
                    "doors": [],
                    "message": "HTTP 401",
                    "meta": {},
                }
            if st_xml == 200 and txt_xml:
                data = self._safe_json(txt_xml)
                payload = data if isinstance(data, dict) else _parse_acs_work_status_xml(txt_xml)
                if payload is not None and shared_st is not None:
                    shared_st.acs_work_status_xml_only = True
            else:
                unsupported = st_xml in (400, 404, 405, 501) or "notSupport" in (txt_xml or "") or "notSupport" in (text or "")
                if unsupported and door_count == 0:
                    return {
                        "ok": True,
                        "supported": False,
                        "auth_error": False,
                        "doors": [],
                        "message": "Máy chấm công (không có relay cửa)",
                        "meta": {},
                    }
                return {
                    "ok": False,
                    "supported": False,
                    "auth_error": False,
                    "doors": [],
                    "message": "Thiết bị không hỗ trợ AcsWorkStatus" if unsupported else f"HTTP {status or st_xml}",
                    "meta": {},
                }

        if payload is None:
            return {
                "ok": False,
                "supported": False,
                "auth_error": False,
                "doors": [],
                "message": f"HTTP {status}",
                "meta": {},
            }

        parsed = parse_acs_work_status(payload, door_count=door_count)
        return {
            "ok": True,
            "supported": parsed["supported"],
            "auth_error": False,
            "doors": parsed["doors"],
            "message": parsed["message"],
            "meta": parsed.get("meta", {}),
        }

    # ---------- Capabilities ----------
    async def _get_capabilities(self, key: str, path: str) -> dict:
        if key in self._caps_cache:
            return self._caps_cache[key]
        shared_st = self._get_shared_state()
        if shared_st is not None:
            cached = shared_st.get_cached_cap(key)
            if cached is not None:
                self._caps_cache[key] = cached
                return cached
        result: dict = {"supported": False, "raw": None, "text": ""}
        for attempt in range(2):
            if self.auth_failed:
                break
            try:
                status, text = await self._request("GET", path, timeout=max(self.timeout, 10.0))
                if status == 401:
                    break
                if status == 200:
                    result = {"supported": True, "raw": self._safe_json(text), "text": text}
                    self._caps_cache[key] = result
                    if shared_st is not None:
                        shared_st.set_cached_cap(key, result)
                    return result
                break
            except Exception as e:
                logger.debug("Capabilities %s attempt %d error: %s", path, attempt + 1, e)
                if attempt == 0:
                    await asyncio.sleep(0.25)
        return result

    @staticmethod
    def _safe_json(text: str):
        try:
            return json.loads(text)
        except Exception:
            return None

    async def get_remote_door_capabilities(self) -> dict:
        caps = await self._get_capabilities(
            "remote_door", "/ISAPI/AccessControl/RemoteControl/door/capabilities"
        )
        door_min, door_max = 1, 0
        cmds: list[str] = []
        text = caps.get("text", "")
        if caps["supported"] and text:
            m = re.search(r"<doorNo\b([^>]*)>", text)
            if m:
                attrs = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
                try:
                    door_min = int(attrs.get("min", 1))
                    door_max = int(attrs.get("max", 0))
                except ValueError:
                    door_max = 0
            else:
                raw = caps.get("raw") or {}
                try:
                    door_node = raw.get("RemoteControlDoor", {}).get("doorNo", {})
                    door_min = int(door_node.get("@min", 1))
                    door_max = int(door_node.get("@max", 0))
                except Exception:
                    pass
            mc = re.search(r'<cmd\b[^>]*opt="([^"]*)"', text)
            if mc:
                cmds = [c.strip() for c in mc.group(1).split(",") if c.strip()]
        return {
            "supported": bool(caps["supported"] and door_max >= door_min and door_max > 0),
            "door_min": door_min,
            "door_max": door_max,
            "commands": cmds or ["open", "close", "alwaysOpen", "alwaysClose"],
        }

    async def get_user_capabilities(self) -> dict:
        caps = await self._get_capabilities(
            "user", "/ISAPI/AccessControl/UserInfo/capabilities?format=json"
        )
        return {
            "supported": caps["supported"],
            "max_results": _extract_max_results(caps.get("text", ""), 10),
        }

    async def get_card_capabilities(self) -> dict:
        caps = await self._get_capabilities(
            "card", "/ISAPI/AccessControl/CardInfo/capabilities?format=json"
        )
        raw = caps.get("raw") or {}
        node = raw.get("CardInfo") if isinstance(raw, dict) and isinstance(raw.get("CardInfo"), dict) else (raw if isinstance(raw, dict) else {})
        card_types: list[str] = []
        support_functions: list[str] = []
        if isinstance(node, dict):
            ct_opt = str((node.get("cardType") or {}).get("@opt") or "").strip() if isinstance(node.get("cardType"), dict) else ""
            if ct_opt:
                card_types = [t.strip() for t in ct_opt.split(",") if t.strip()]
            sf_opt = str((node.get("supportFunction") or {}).get("@opt") or "").strip() if isinstance(node.get("supportFunction"), dict) else ""
            if sf_opt:
                support_functions = [f.strip().lower() for f in sf_opt.split(",") if f.strip()]
        return {
            "supported": caps["supported"],
            "max_results": _extract_max_results(caps.get("text", ""), 5),
            "card_types": card_types,
            "support_functions": support_functions,
        }

    async def get_event_capabilities(self) -> dict:
        caps = await self._get_capabilities(
            "event", "/ISAPI/AccessControl/AcsEvent/capabilities?format=json"
        )
        return {
            "supported": caps["supported"],
            "max_results": _extract_max_results(caps.get("text", ""), 5),
        }

    async def get_fdlib_capabilities(self) -> dict:
        caps = await self._get_capabilities(
            "fdlib", "/ISAPI/Intelligent/FDLib/capabilities?format=json"
        )
        raw = caps.get("raw") or {}
        not_supported = isinstance(raw, dict) and raw.get("subStatusCode") == "notSupport"
        supported = bool(caps["supported"] and not not_supported)
        return {
            "supported": supported,
            "fd_max_num": raw.get("FDMaxNum") if isinstance(raw, dict) else None,
            "fd_record_max": raw.get("FDRecordDataMaxNum") if isinstance(raw, dict) else None,
        }

    async def get_right_plan_capabilities(self) -> dict:
        caps = await self._get_capabilities(
            "right_plan", "/ISAPI/AccessControl/UserRightPlanTemplate/capabilities?format=json"
        )
        raw = caps.get("raw") or {}
        not_supported = isinstance(raw, dict) and raw.get("subStatusCode") == "notSupport"
        return {"supported": bool(caps["supported"] and not not_supported)}

    async def get_fingerprint_capabilities(self) -> dict:
        caps = await self._get_capabilities(
            "fingerprint_cfg", "/ISAPI/AccessControl/FingerPrintCfg/capabilities?format=json"
        )
        raw = caps.get("raw") or {}
        node = raw.get("FingerPrintCfg") if isinstance(raw, dict) and isinstance(raw.get("FingerPrintCfg"), dict) else (raw if isinstance(raw, dict) else {})
        not_supported = isinstance(raw, dict) and raw.get("subStatusCode") == "notSupport"
        supported = bool(caps["supported"] and not not_supported and bool(node))
        max_reader = 1
        max_finger_id = 10
        finger_types: list[str] = ["normalFP"]
        if isinstance(node, dict):
            try:
                max_reader = int((node.get("enableCardReader") or {}).get("@max") or 1)
            except (TypeError, ValueError):
                max_reader = 1
            try:
                max_finger_id = int((node.get("fingerPrintID") or {}).get("@max") or 10)
            except (TypeError, ValueError):
                max_finger_id = 10
            opt = str((node.get("fingerType") or {}).get("@opt") or "").strip()
            if opt:
                finger_types = [t.strip() for t in opt.split(",") if t.strip()]
        return {
            "supported": supported,
            "max_reader": max(1, max_reader),
            "max_finger_id": max(1, max_finger_id),
            "finger_types": finger_types,
            "is_support_setup": bool(node.get("isSupportSetUp", True)) if isinstance(node, dict) else True,
        }

    async def get_capture_fingerprint_capabilities(self) -> dict:
        caps = await self._get_capabilities(
            "capture_fp", "/ISAPI/AccessControl/CaptureFingerPrint/capabilities"
        )
        text = caps.get("text", "") or ""
        raw = caps.get("raw") or {}
        not_supported = (
            "notSupport" in text
            or (isinstance(raw, dict) and raw.get("subStatusCode") == "notSupport")
        )
        supported = bool(caps["supported"] and not not_supported and ("CaptureFingerPrint" in text or bool(raw)))
        max_finger_no = 10
        m = re.search(r'<fingerNo[^>]*\bmax="(\d+)"', text)
        if m:
            try:
                max_finger_no = int(m.group(1))
            except ValueError:
                pass
        return {"supported": supported, "max_finger_no": max_finger_no}

    # ---------- Fingerprints ----------
    async def capture_fingerprint(
        self,
        reader_no: int = 1,
        finger_no: int = 1,
        timeout: float = 20.0,
    ) -> dict:
        """Activate device fingerprint sensor via POST /ISAPI/AccessControl/CaptureFingerPrint.

        Supports both XML (DS-K1A802AMF-B / DS-K1T320MFWX) and JSON responses.
        """
        fno = max(1, min(int(finger_no or 1), 10))
        rno = max(1, min(int(reader_no or 1), 8))
        req_timeout = max(5.0, min(float(timeout or 20.0), 60.0))

        cap = await self.get_capture_fingerprint_capabilities()
        if self.auth_failed:
            return {"ok": False, "supported": False, "message": "HTTP 401: Lỗi xác thực thiết bị"}
        if not cap["supported"]:
            return {
                "ok": False,
                "supported": False,
                "message": (
                    "Thiết bị này không hỗ trợ thu vân tay trực tuyến qua ISAPI CaptureFingerPrint. "
                    "Hãy chọn máy chấm công / terminal có mắt đọc trực tiếp (A.CC.HC, A.CC.QA, A.CC.Xuong, A.CT.1)."
                ),
            }

        xml_body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<CaptureFingerPrintCond version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
            f"<fingerNo>{fno}</fingerNo>"
            "</CaptureFingerPrintCond>"
        )
        try:
            st, text = await self._request(
                "POST",
                "/ISAPI/AccessControl/CaptureFingerPrint",
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=req_timeout,
            )
        except httpx.TimeoutException:
            return {
                "ok": False,
                "supported": True,
                "message": f"Hết thời gian chờ ({int(req_timeout)}s) đặt ngón tay lên mắt đọc. Vui lòng thử lại.",
            }
        except Exception as e:
            return {"ok": False, "supported": True, "message": f"Lỗi kết nối khi thu vân tay: {e}"}

        # JSON fallback if XML returned 400/404 and not 401
        if st in (400, 404, 415) and not self.auth_failed and "notSupport" not in (text or ""):
            try:
                st_j, text_j = await self._request(
                    "POST",
                    "/ISAPI/AccessControl/CaptureFingerPrint?format=json",
                    content={"CaptureFingerPrintCond": {"fingerNo": fno, "cardReaderNo": rno}},
                    headers={"Content-Type": "application/json"},
                    timeout=req_timeout,
                )
                if st_j == 200:
                    st, text = st_j, text_j
            except Exception:
                pass

        if st == 401 or self.auth_failed:
            return {"ok": False, "supported": True, "message": "HTTP 401: Lỗi xác thực thiết bị"}
        if st != 200 or not text:
            return {"ok": False, "supported": True, "message": f"Thu vân tay thất bại (HTTP {st}): {(text or '')[:160]}"}

        template_data = ""
        quality: int | None = None
        returned_fno = fno

        data = self._safe_json(text)
        if isinstance(data, dict):
            node = data.get("CaptureFingerPrint", data)
            if isinstance(node, dict):
                template_data = str(node.get("fingerData") or "").strip()
                q_raw = node.get("fingerPrintQuality")
                if q_raw is not None and str(q_raw).strip().isdigit():
                    quality = int(str(q_raw).strip())
                if node.get("fingerNo") is not None:
                    try:
                        returned_fno = int(node.get("fingerNo"))
                    except (TypeError, ValueError):
                        pass
        else:
            info = _parse_xml_info(text)
            template_data = str(info.get("fingerData") or "").strip()
            q_raw = info.get("fingerPrintQuality")
            if q_raw and str(q_raw).strip().isdigit():
                quality = int(str(q_raw).strip())
            if info.get("fingerNo") and str(info.get("fingerNo")).isdigit():
                returned_fno = int(info["fingerNo"])

        if not template_data:
            return {
                "ok": False,
                "supported": True,
                "message": "Thiết bị không trả về mẫu vân tay (có thể người dùng chưa đặt tay hoặc chất lượng chưa đạt).",
            }

        return {
            "ok": True,
            "supported": True,
            "finger_no": max(1, min(returned_fno, 10)),
            "template_data": template_data,
            "quality": quality,
            "message": "Thu mẫu vân tay thành công",
        }

    async def get_fingerprint_count(self) -> int | None:
        """Return total fingerprint count stored on device, or None if endpoint unsupported."""
        if self.auth_failed:
            return None
        try:
            st, text = await self._request(
                "GET",
                "/ISAPI/AccessControl/FingerPrint/Count?format=json",
                timeout=min(self.timeout, 8.0),
            )
            if st == 200 and text:
                data = self._safe_json(text) or {}
                node = data.get("FingerPrintCount", data) if isinstance(data, dict) else {}
                if isinstance(node, dict):
                    for k in ("fingerPrintNumber", "fpNumber", "count", "total"):
                        if k in node:
                            try:
                                return int(node[k])
                            except (TypeError, ValueError):
                                pass
            if st != 401 and not self.auth_failed:
                st_x, text_x = await self._request(
                    "GET",
                    "/ISAPI/AccessControl/FingerPrint/Count",
                    timeout=min(self.timeout, 8.0),
                )
                if st_x == 200 and text_x and "<" in text_x:
                    try:
                        root = ET.fromstring(text_x)
                        for el in root.iter():
                            tag = el.tag.split("}")[-1] if "}" in el.tag else el.tag
                            if tag in ("fingerPrintNumber", "fpNumber", "count") and el.text:
                                return int(el.text.strip())
                    except Exception:
                        pass
        except Exception as e:
            logger.debug("get_fingerprint_count %s failed: %s", self.host, e)
        return None

    @staticmethod
    def _is_no_fp_response(status: int, text: str) -> bool:
        """Detect Hikvision 'no fingerprint at this slot/user' HTTP 400 responses (e.g. DS-K1A802AMF-B)."""
        if status != 400 or not text:
            return False
        low = text.lower()
        return (
            "fingerprintnotlinkemployeeidorcard" in low
            or "0x6000601b" in low
            or "1610637339" in low
            or '"status":"nofp"' in low.replace(" ", "")
        )

    def _parse_fp_json(
        self,
        text: str,
        requested_fid: int | None = None,
    ) -> tuple[list[tuple[dict, int | None]], str]:
        """Parse FingerPrintUpload JSON response into list of (normalized_fp, explicit_fid) and status string."""
        data = self._safe_json(text) or {}
        if not isinstance(data, dict):
            return [], ""
        info = data.get("FingerPrintInfo", data)
        if not isinstance(info, dict):
            return [], ""
        status_str = str(
            info.get("status") or info.get("responseStatusStrg") or ""
        ).strip()
        fp_list = info.get("FingerPrintList") or []
        if isinstance(fp_list, dict):
            fp_list = [fp_list]
        parsed: list[tuple[dict, int | None]] = []
        for item in fp_list:
            if not isinstance(item, dict):
                continue
            tdata = str(item.get("fingerData") or "").strip()
            if not tdata:
                continue
            raw_fno = item.get("fingerPrintID")
            if raw_fno is None or raw_fno == "":
                raw_fno = item.get("fingerNo")
            explicit_fno: int | None = None
            if raw_fno is not None and raw_fno != "":
                try:
                    explicit_fno = int(raw_fno)
                except (TypeError, ValueError):
                    explicit_fno = None
            fno = explicit_fno if explicit_fno is not None else (requested_fid if requested_fid is not None else 1)
            if not (1 <= fno <= 10):
                continue
            ftype = str(item.get("fingerType") or "normalFP").strip() or "normalFP"
            try:
                rno = int(item.get("cardReaderNo") or 1)
            except (TypeError, ValueError):
                rno = 1
            parsed.append((
                {
                    "finger_no": fno,
                    "finger_type": ftype,
                    "template_data": tdata,
                    "card_reader_no": rno,
                },
                explicit_fno,
            ))
        return parsed, status_str

    async def get_user_fingerprints(
        self,
        employee_no: str,
        card_reader_no: int | None = None,
        expected_count: int | None = None,
    ) -> list[dict]:
        """Read all registered fingerprint templates for an employee via POST /ISAPI/AccessControl/FingerPrintUpload.

        Hikvision ISAPI devices (DS-K1T320MFWX, DS-K1A802AMF-B, DS-K2604T) return only the first
        fingerprint slot when FingerPrintUpload is called without ``fingerPrintID``. In addition,
        DS-K1A802AMF-B ignores ``fingerPrintID`` unless ``cardReaderNo`` is also supplied (and
        returns HTTP 400 ``fingerprintNotLinkEmployeeIdOrCard`` for empty slots). This method
        auto-detects these behaviors and retrieves every registered slot 1..10.
        """
        self.last_fp_error = False
        emp = str(employee_no or "").strip()
        if not emp or self.auth_failed:
            return []
        if expected_count is not None:
            try:
                expected_count = int(expected_count)
            except (TypeError, ValueError):
                expected_count = None
            if expected_count is not None and expected_count <= 0:
                return []

        req_timeout = min(max(self.timeout, 6.0), 10.0)
        by_fno: dict[int, dict] = {}
        seen_templates: set[str] = set()

        def _merge_parsed(parsed: list[tuple[dict, int | None]]) -> int:
            added_here = 0
            for fp, explicit_fno in parsed:
                fno = fp["finger_no"]
                tdata = fp["template_data"]
                # If firmware omitted fingerPrintID and echoed an already-seen template, ignore duplicate
                if explicit_fno is None and tdata in seen_templates:
                    continue
                if fno in by_fno:
                    continue
                by_fno[fno] = fp
                seen_templates.add(tdata)
                added_here += 1
            return added_here

        # Step 1: Initial query without fingerPrintID
        init_cond: dict[str, Any] = {
            "searchID": "fp_" + uuid.uuid4().hex[:10],
            "employeeNo": emp,
        }
        if card_reader_no is not None and int(card_reader_no) >= 1:
            init_cond["cardReaderNo"] = int(card_reader_no)

        init_status_str = ""
        try:
            st, text = await self._request(
                "POST",
                "/ISAPI/AccessControl/FingerPrintUpload?format=json",
                content={"FingerPrintCond": init_cond},
                headers={"Content-Type": "application/json"},
                timeout=req_timeout,
            )
            if st == 200 and text:
                parsed, init_status_str = self._parse_fp_json(text, requested_fid=None)
                _merge_parsed(parsed)
            elif self._is_no_fp_response(st, text):
                init_status_str = "NoFP"
            elif st in (400, 403, 404, 405, 500, 501, 503):
                # Check XML fallback once; if that also fails, flag last_fp_error
                xml_body = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<FingerPrintCond version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
                    f"<searchID>{init_cond['searchID']}</searchID>"
                    f"<employeeNo>{emp}</employeeNo>"
                    "</FingerPrintCond>"
                )
                st_x, text_x = await self._request(
                    "POST",
                    "/ISAPI/AccessControl/FingerPrintUpload",
                    content=xml_body,
                    headers={"Content-Type": "application/xml"},
                    timeout=req_timeout,
                )
                if st_x == 200 and text_x and "<" in text_x:
                    try:
                        root = ET.fromstring(text_x)
                        xml_parsed: list[tuple[dict, int | None]] = []
                        for el in root.iter():
                            tag = el.tag.split("}")[-1] if "}" in el.tag else el.tag
                            if tag in ("FingerPrint", "FingerPrintInfo"):
                                row = {}
                                for ch in el:
                                    ct = ch.tag.split("}")[-1] if "}" in ch.tag else ch.tag
                                    row[ct] = (ch.text or "").strip()
                                tdata = str(row.get("fingerData") or "").strip()
                                if not tdata:
                                    continue
                                raw_fno = row.get("fingerPrintID") or row.get("fingerNo")
                                exp_fno: int | None = None
                                if raw_fno:
                                    try:
                                        exp_fno = int(raw_fno)
                                    except (TypeError, ValueError):
                                        exp_fno = None
                                fno = exp_fno if exp_fno is not None else 1
                                if 1 <= fno <= 10:
                                    try:
                                        rno = int(row.get("cardReaderNo") or 1)
                                    except (TypeError, ValueError):
                                        rno = 1
                                    xml_parsed.append((
                                        {
                                            "finger_no": fno,
                                            "finger_type": str(row.get("fingerType") or "normalFP").strip() or "normalFP",
                                            "template_data": tdata,
                                            "card_reader_no": rno,
                                        },
                                        exp_fno,
                                    ))
                        _merge_parsed(xml_parsed)
                    except Exception:
                        pass
                elif st_x != 200:
                    self.last_fp_error = True
                    return []
        except Exception as e:
            self.last_fp_error = True
            logger.warning("get_user_fingerprints %s emp=%s error: %s", self.host, emp, e)
            return []

        if self.auth_failed:
            return [by_fno[k] for k in sorted(by_fno.keys())]

        # Fast-return cases after initial call:
        # 1) Confirmed 0 fingerprints (no expected_count overriding)
        if not by_fno and (expected_count is None or init_status_str.lower() == "nofp"):
            return []
        # 2) Already satisfied expected_count
        if expected_count is not None and len(by_fno) >= expected_count:
            return [by_fno[k] for k in sorted(by_fno.keys())]
        # 3) Firmware natively returned multiple distinct fingerprints in 1 response (not paginated)
        if expected_count is None and len(by_fno) >= 2 and init_status_str.upper() != "MORE":
            return [by_fno[k] for k in sorted(by_fno.keys())]

        # Step 2: Probe individual fingerPrintID slots (1..10)
        first_fid = min(by_fno.keys()) if by_fno else 1
        detected_reader_no = (
            int(card_reader_no)
            if (card_reader_no is not None and int(card_reader_no) >= 1)
            else (by_fno[first_fid]["card_reader_no"] if by_fno else 1)
        )
        candidate_fids = [fid for fid in range(first_fid + 1, 11) if fid not in by_fno]
        if first_fid > 1:
            candidate_fids.extend(fid for fid in range(1, first_fid) if fid not in by_fno)
        if not by_fno:
            candidate_fids = list(range(1, 11))

        async def _query_slot(fid: int, use_reader: bool) -> tuple[int, str, list[tuple[dict, int | None]], str]:
            cond: dict[str, Any] = {
                "searchID": f"fp{fid}_" + uuid.uuid4().hex[:8],
                "employeeNo": emp,
                "fingerPrintID": fid,
            }
            if use_reader and detected_reader_no >= 1:
                cond["cardReaderNo"] = detected_reader_no
            st_s, txt_s = await self._request(
                "POST",
                "/ISAPI/AccessControl/FingerPrintUpload?format=json",
                content={"FingerPrintCond": cond},
                headers={"Content-Type": "application/json"},
                timeout=req_timeout,
            )
            if st_s == 200 and txt_s:
                parsed_s, stat_s = self._parse_fp_json(txt_s, requested_fid=fid)
                return st_s, txt_s, parsed_s, stat_s
            return st_s, txt_s, [], ""

        consecutive_misses = 0
        for fid in candidate_fids:
            if self.auth_failed:
                break
            if expected_count is not None and len(by_fno) >= expected_count:
                break
            use_reader = (card_reader_no is not None and int(card_reader_no) >= 1) or self._fp_needs_card_reader
            try:
                st_s, txt_s, parsed_s, stat_s = await _query_slot(fid, use_reader=use_reader)
            except Exception as e:
                logger.debug("get_user_fingerprints %s emp=%s fid=%d error: %s", self.host, emp, fid, e)
                break

            if self.auth_failed:
                break

            # Detect DS-K1A802AMF-B quirk: querying fingerPrintID without cardReaderNo ignores
            # fingerPrintID and echoes back an earlier slot (e.g. fingerPrintID=1) or same template.
            if not use_reader and st_s == 200 and parsed_s:
                ignored_fid = all(
                    (exp_fno is not None and exp_fno != fid and exp_fno in by_fno)
                    or (exp_fno is None and fp_item["template_data"] in seen_templates)
                    for fp_item, exp_fno in parsed_s
                )
                if ignored_fid:
                    try:
                        st_r, txt_r, parsed_r, stat_r = await _query_slot(fid, use_reader=True)
                    except Exception:
                        st_r, txt_r, parsed_r, stat_r = 0, "", [], ""
                    if self.auth_failed:
                        break
                    # If passing cardReaderNo produced the requested slot OR a clean NoFP/400 slot-empty
                    # response, remember that this device requires cardReaderNo with fingerPrintID.
                    got_target = any(
                        (exp_fno == fid) or (exp_fno is None and fp_item["template_data"] not in seen_templates)
                        for fp_item, exp_fno in parsed_r
                    )
                    if got_target or self._is_no_fp_response(st_r, txt_r) or (st_r == 200 and stat_r.lower() == "nofp"):
                        self._fp_needs_card_reader = True
                        st_s, txt_s, parsed_s, stat_s = st_r, txt_r, parsed_r, stat_r

            added = _merge_parsed(parsed_s) if st_s == 200 else 0
            if added > 0:
                consecutive_misses = 0
                if expected_count is not None and len(by_fno) >= expected_count:
                    break
            else:
                consecutive_misses += 1
                # When expected_count is unknown (DS-K1A802AMF-B / DS-K2604T), stop early after
                # consecutive empty slots while still tolerating deleted-slot gaps.
                if expected_count is None:
                    miss_limit = 2 if len(by_fno) >= 2 else 3
                    if consecutive_misses >= miss_limit:
                        break

        return [by_fno[k] for k in sorted(by_fno.keys())]

    def _parse_fp_status_response(self, text: str) -> tuple[list[dict[str, Any]], int | None]:
        """Parse Hikvision FingerPrintStatus from JSON or XML into normalized reader entries."""
        entries: list[dict[str, Any]] = []
        total_st: int | None = None

        data = self._safe_json(text)
        if isinstance(data, dict):
            fp_st = data.get("FingerPrintStatus", data)
            if isinstance(fp_st, dict):
                raw_total = fp_st.get("totalStatus")
                if raw_total is not None and str(raw_total).strip() != "":
                    try:
                        total_st = int(raw_total)
                    except (TypeError, ValueError):
                        total_st = None
                raw_list = fp_st.get("StatusList")
                if isinstance(raw_list, dict):
                    raw_list = [raw_list]
                if isinstance(raw_list, list):
                    for s in raw_list:
                        if not isinstance(s, dict):
                            continue
                        raw_id = s.get("id")
                        rid: int | None = None
                        if raw_id is not None and str(raw_id).strip() != "":
                            try:
                                rid = int(raw_id)
                            except (TypeError, ValueError):
                                rid = None
                        try:
                            recv_st = int(s.get("cardReaderRecvStatus", 0) or 0)
                        except (TypeError, ValueError):
                            recv_st = 0
                        entries.append({
                            "id": rid,
                            "recv_status": recv_st,
                            "error_msg": str(s.get("errorMsg") or "").strip(),
                        })
            return entries, total_st

        if text and "<" in text:
            try:
                root = ET.fromstring(text)
                for el in root.iter():
                    tag = el.tag.split("}")[-1] if "}" in el.tag else el.tag
                    if tag == "totalStatus" and el.text and el.text.strip():
                        try:
                            total_st = int(el.text.strip())
                        except (TypeError, ValueError):
                            pass
                    elif tag == "StatusList":
                        for ch in list(el):
                            row: dict[str, str] = {}
                            for sub in list(ch):
                                stg = sub.tag.split("}")[-1] if "}" in sub.tag else sub.tag
                                row[stg] = (sub.text or "").strip()
                            if not row:
                                continue
                            rid = None
                            if row.get("id"):
                                try:
                                    rid = int(row["id"])
                                except (TypeError, ValueError):
                                    rid = None
                            try:
                                recv_st = int(row.get("cardReaderRecvStatus") or 0)
                            except (TypeError, ValueError):
                                recv_st = 0
                            entries.append({
                                "id": rid,
                                "recv_status": recv_st,
                                "error_msg": str(row.get("errorMsg") or "").strip(),
                            })
            except Exception:
                pass
        return entries, total_st

    @staticmethod
    def _extract_online_reader_ids(raw_readers: Any) -> set[int]:
        """Extract 1-based online card reader IDs from AcsWorkStatus.cardReaderOnlineStatus."""
        vals = _coerce_status_array(raw_readers)
        if not vals:
            return set()
        is_bitmap = (
            any(isinstance(x, bool) for x in vals)
            or any(x == 0 for x in vals)
            or (
                len(vals) > 1
                and len(set(vals)) < len(vals)
                and all(x in (0, 1) for x in vals)
            )
        )
        if is_bitmap:
            return {idx + 1 for idx, val in enumerate(vals) if bool(val)}
        return {int(x) for x in vals if int(x) >= 1}

    @staticmethod
    def _filter_readers_by_online(
        readers: list[int],
        online_readers: set[int] | None,
        max_reader: int,
    ) -> list[int]:
        """Keep only online RS-485 readers per door on multi-door controllers (e.g. DS-K2604T [1,3,5,7]).

        If a requested door has no online readers reported (or AcsWorkStatus is unavailable),
        keeps that door's original requested reader pair so failures are still detected and reported.
        """
        if not online_readers or max_reader < 2 or len(readers) <= 1:
            return readers
        by_door: dict[int, list[int]] = {}
        for r in readers:
            dno = (r + 1) // 2
            by_door.setdefault(dno, []).append(r)
        filtered: list[int] = []
        for dno in sorted(by_door.keys()):
            d_readers = by_door[dno]
            d_online = [r for r in d_readers if r in online_readers]
            filtered.extend(d_online if d_online else d_readers)
        return sorted(set(filtered))

    async def get_online_card_readers(self) -> set[int] | None:
        """Read and cache online card reader IDs from AcsWorkStatus (read-only, 1 GET per adapter)."""
        if self._online_readers_checked:
            return self._online_readers_cache
        if self.auth_failed:
            return None
        self._online_readers_checked = True
        try:
            st, text = await self._request(
                "GET",
                "/ISAPI/AccessControl/AcsWorkStatus?format=json",
                timeout=min(self.timeout, 5.0),
            )
            if st != 200 or not text:
                return None
            payload = self._safe_json(text)
            if not isinstance(payload, dict):
                payload = _parse_acs_work_status_xml(text)
            if not isinstance(payload, dict):
                return None
            node = (
                payload.get("AcsWorkStatus")
                if isinstance(payload.get("AcsWorkStatus"), dict)
                else payload
            )
            if "cardReaderOnlineStatus" not in node:
                return None
            online = self._extract_online_reader_ids(node.get("cardReaderOnlineStatus"))
            if online:
                self._online_readers_cache = online
                return online
        except Exception as e:
            logger.debug("get_online_card_readers %s failed: %s", self.host, e)
        return None

    async def push_user_fingerprint(
        self,
        employee_no: str,
        finger_no: int,
        template_data: str,
        card_reader_nos: list[int] | None = None,
        finger_type: str = "normalFP",
    ) -> dict:
        """Push a fingerprint template to device via FingerPrint/SetUp (with FingerPrintDownload fallback).

        Skips gracefully without error if the target device does not support fingerprints.
        """
        emp = str(employee_no or "").strip()[:32]
        tdata = str(template_data or "").strip()
        if not emp or not tdata:
            return {"ok": False, "skipped": True, "message": "Thiếu mã nhân viên hoặc dữ liệu mẫu vân tay"}
        caps = await self.get_fingerprint_capabilities()
        if self.auth_failed:
            return {"ok": False, "skipped": False, "message": "HTTP 401: Lỗi xác thực thiết bị"}
        if not caps["supported"]:
            return {"ok": False, "skipped": True, "message": "Thiết bị không hỗ trợ FingerPrintCfg"}

        fno = max(1, min(int(finger_no or 1), int(caps.get("max_finger_id") or 10)))
        max_reader = int(caps.get("max_reader") or 1)
        if card_reader_nos:
            readers = sorted({int(r) for r in card_reader_nos if 1 <= int(r) <= max_reader})
        else:
            readers = [1]
        if not readers:
            readers = [1]

        # Avoid pushing to unwired/offline RS-485 readers (e.g. even readers 2,4,6,8 on DS-K2604T)
        if max_reader >= 2 and len(readers) > 1:
            online_readers = await self.get_online_card_readers()
            if self.auth_failed:
                return {"ok": False, "skipped": False, "message": "HTTP 401: Lỗi xác thực thiết bị"}
            readers = self._filter_readers_by_online(readers, online_readers, max_reader)

        allowed_types = caps.get("finger_types") or ["normalFP"]
        ftype = str(finger_type or "normalFP").strip()
        if ftype == "duressFP" and "hijackFP" in allowed_types:
            ftype = "hijackFP"
        if ftype not in allowed_types:
            ftype = "normalFP" if "normalFP" in allowed_types else allowed_types[0]

        payload = {
            "FingerPrintCfg": {
                "employeeNo": emp,
                "enableCardReader": readers,
                "fingerPrintID": fno,
                "fingerType": ftype,
                "fingerData": tdata,
            }
        }

        door_readers: dict[int, list[int]] = {}
        for r in readers:
            dno = (r + 1) // 2 if max_reader >= 2 else 1
            door_readers.setdefault(dno, []).append(r)

        endpoints = (
            ["/ISAPI/AccessControl/FingerPrintDownload?format=json"]
            if self._fp_setup_unsupported
            else [
                "/ISAPI/AccessControl/FingerPrint/SetUp?format=json",
                "/ISAPI/AccessControl/FingerPrintDownload?format=json",
            ]
        )

        # Gentle pacing on DS-K2604T RS-485 bus between consecutive fingerprint pushes
        # (and briefly after UserInfo/CardInfo writes) to prevent HTTP 400 deviceBusy bursts.
        now_m = time.monotonic()
        wait_needed = 0.0
        if self._last_fp_monotonic > 0 and self._fp_pacing_delay > 0:
            wait_needed = max(wait_needed, self._fp_pacing_delay - (now_m - self._last_fp_monotonic))
        elif self._last_write_monotonic > 0 and self._post_write_fp_delay > 0:
            wait_needed = max(wait_needed, self._post_write_fp_delay - (now_m - self._last_write_monotonic))
        if wait_needed > 0:
            await asyncio.sleep(wait_needed)

        last_msg = "Không đẩy được vân tay"
        status_fail_msg: str | None = None
        for ep in endpoints:
            if self.auth_failed:
                return {"ok": False, "skipped": False, "message": "HTTP 401"}
            try:
                st, text = await self._request_with_busy_retry(
                    "POST",
                    ep,
                    content=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=max(self.timeout, 12.0),
                )
            except Exception as e:
                last_msg = str(e)
                continue
            finally:
                ts_now = time.monotonic()
                self._last_fp_monotonic = ts_now
                self._last_write_monotonic = ts_now

            if st == 404 or "notSupport" in (text or ""):
                if ep.startswith("/ISAPI/AccessControl/FingerPrint/SetUp"):
                    self._fp_setup_unsupported = True
                last_msg = f"HTTP {st}: notSupport"
                continue
            if _is_ok_response(st, text):
                status_entries, total_st = self._parse_fp_status_response(text or "")
                if status_entries:
                    status_by_id = {
                        e["id"]: e for e in status_entries if e.get("id") is not None
                    }
                    ok_all = [e for e in status_entries if e["recv_status"] == 1]
                    if status_by_id:
                        failed_doors: list[str] = []
                        for dno in sorted(door_readers.keys()):
                            d_readers = door_readers[dno]
                            reported = [status_by_id[r] for r in d_readers if r in status_by_id]
                            if any(e["recv_status"] == 1 for e in reported):
                                continue
                            if not reported and total_st == 1 and ok_all:
                                continue
                            r_label = ",".join(f"R{r}" for r in d_readers)
                            if reported:
                                detail = ", ".join(
                                    f"R{e['id']}:{e['error_msg']}({e['recv_status']})"
                                    if e["error_msg"] and e["error_msg"].lower() != "ok"
                                    else f"R{e['id']}:{e['recv_status']}"
                                    for e in reported
                                )
                            else:
                                detail = "không có phản hồi từ đầu đọc"
                            failed_doors.append(f"Cửa {dno} ({r_label}) không nhận được vân tay: {detail}")
                        if not failed_doors:
                            return {"ok": True, "skipped": False, "message": f"Đã đẩy vân tay #{fno} (readers={readers})"}
                        status_fail_msg = "; ".join(failed_doors)
                        last_msg = status_fail_msg
                        continue
                    if ok_all or total_st == 1:
                        return {"ok": True, "skipped": False, "message": f"Đã đẩy vân tay #{fno} (readers={readers})"}
                    err_msgs = ", ".join(
                        f"R{e.get('id')}:{e.get('error_msg') or e.get('recv_status')}"
                        for e in status_entries
                    )
                    status_fail_msg = f"Reader status: {err_msgs}"
                    last_msg = status_fail_msg
                    continue
                if total_st is not None and total_st == 0:
                    status_fail_msg = f"Thiết bị trả về totalStatus=0 (readers={readers})"
                    last_msg = status_fail_msg
                    continue
                return {"ok": True, "skipped": False, "message": f"Đã đẩy vân tay #{fno}"}
            last_msg = f"HTTP {st}: {(text or '')[:160]}"
            if _is_device_busy_response(st, text):
                # Already exhausted busy retries on this endpoint; avoid hammering a second endpoint.
                break

        return {"ok": False, "skipped": False, "message": status_fail_msg or last_msg}

    async def get_right_plan_template(self, template_no: int) -> dict | None:
        try:
            status, text = await self._request(
                "GET", f"/ISAPI/AccessControl/UserRightPlanTemplate/{int(template_no)}?format=json"
            )
            if status != 200:
                return None
            data = json.loads(text)
            return data.get("UserRightPlanTemplate", data)
        except Exception:
            return None

    # ---------- Users ----------
    async def fetch_persons(self) -> list[dict]:
        users: list[dict] = []
        self.last_error = None
        try:
            caps = await self.get_user_capabilities()
            if self.auth_failed:
                return []
            if not caps["supported"]:
                logger.info("UserInfo/capabilities not supported on %s", self.host)
                return []
            page_size = max(1, min(int(caps["max_results"] or 10), 30))
            search_id = "search_" + uuid.uuid4().hex[:12]
            position = 0
            page_timeout = max(self.timeout, 10.0)
            for _ in range(2000):
                body = {
                    "UserInfoSearchCond": {
                        "searchID": search_id,
                        "searchResultPosition": position,
                        "maxResults": page_size,
                    }
                }
                status, text = 0, ""
                last_exc: Exception | None = None
                for attempt in range(3):
                    if self.auth_failed:
                        break
                    try:
                        status, text = await self._request(
                            "POST", "/ISAPI/AccessControl/UserInfo/Search?format=json",
                            content=body, headers={"Content-Type": "application/json"},
                            timeout=page_timeout,
                        )
                        last_exc = None
                        if status == 200 or status == 401 or (400 <= status < 500):
                            break
                    except Exception as e:
                        last_exc = e
                    if attempt < 2 and not self.auth_failed:
                        await asyncio.sleep(0.25 * (attempt + 1))
                if last_exc is not None:
                    self.last_error = f"{type(last_exc).__name__}: {last_exc}" if str(last_exc) else type(last_exc).__name__
                    logger.warning("Fetch persons %s page %d error: %s", self.host, position, self.last_error)
                    break
                if status != 200:
                    self.last_error = f"HTTP {status}: {text[:120]}"
                    logger.warning("Fetch persons %s: HTTP %s - %s", self.host, status, text[:200])
                    break
                data = self._safe_json(text) or {}
                search = data.get("UserInfoSearch", data)
                page = search.get("UserInfo", []) or []
                if isinstance(page, dict):
                    page = [page]
                users.extend(page)
                total = int(search.get("totalMatches") or 0)
                state = search.get("responseStatusStrg", "")
                position += len(page)
                if _should_stop_pagination(page, state, total, position, page_size):
                    break
            logger.info("Fetched %d users from %s", len(users), self.host)
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
            logger.warning("Fetch persons %s error: %s", self.host, self.last_error)
        return users

    async def fetch_cards(self) -> list[dict]:
        cards: list[dict] = []
        try:
            caps = await self.get_card_capabilities()
            if self.auth_failed or not caps["supported"]:
                return []
            page_size = max(1, min(int(caps["max_results"] or 5), 30))
            search_id = "card_" + uuid.uuid4().hex[:12]
            position = 0
            page_timeout = max(self.timeout, 10.0)
            for _ in range(2000):
                body = {
                    "CardInfoSearchCond": {
                        "searchID": search_id,
                        "searchResultPosition": position,
                        "maxResults": page_size,
                    }
                }
                status, text = 0, ""
                last_exc: Exception | None = None
                for attempt in range(3):
                    if self.auth_failed:
                        break
                    try:
                        status, text = await self._request(
                            "POST", "/ISAPI/AccessControl/CardInfo/Search?format=json",
                            content=body, headers={"Content-Type": "application/json"},
                            timeout=page_timeout,
                        )
                        last_exc = None
                        if status == 200 or status == 401 or (400 <= status < 500):
                            break
                    except Exception as e:
                        last_exc = e
                    if attempt < 2 and not self.auth_failed:
                        await asyncio.sleep(0.25 * (attempt + 1))
                if last_exc is not None:
                    logger.warning("Fetch cards %s page %d error: %s", self.host, position, repr(last_exc))
                    break
                if status != 200:
                    logger.warning("Fetch cards %s: HTTP %s - %s", self.host, status, text[:200])
                    break
                data = self._safe_json(text) or {}
                search = data.get("CardInfoSearch", data)
                page = search.get("CardInfo", []) or []
                if isinstance(page, dict):
                    page = [page]
                cards.extend(page)
                total = int(search.get("totalMatches") or 0)
                state = search.get("responseStatusStrg", "")
                position += len(page)
                if _should_stop_pagination(page, state, total, position, page_size):
                    break
        except Exception as e:
            logger.warning("Fetch cards %s error: %s", self.host, e)
        return cards

    async def create_person(self, employee_number: str, full_name: str, **kwargs) -> bool:
        try:
            body = self._user_info_body(employee_number, full_name, **kwargs)
            status, text = await self._request_with_busy_retry(
                "POST", "/ISAPI/AccessControl/UserInfo/Record?format=json",
                content=body, headers={"Content-Type": "application/json"},
            )
            if _is_ok_response(status, text):
                self.last_error = None
                self._last_write_monotonic = time.monotonic()
                logger.info("Created person %s on %s", employee_number, self.host)
                return True
            if self.auth_failed:
                self.last_error = f"HTTP {status}: {(text or '')[:200]}"
                return False
            if _is_employee_already_exist_response(status, text):
                logger.info(
                    "Person %s already exists on %s (UserInfo/Record -> employeeNoAlreadyExist); "
                    "falling back to update with full doorRight=%s",
                    employee_number, self.host, body.get("UserInfo", {}).get("doorRight"),
                )
                m_status, m_text = await self._request_with_busy_retry(
                    "PUT", "/ISAPI/AccessControl/UserInfo/Modify?format=json",
                    content=body, headers={"Content-Type": "application/json"},
                )
                if _is_ok_response(m_status, m_text):
                    self.last_error = None
                    self._last_write_monotonic = time.monotonic()
                    logger.info("Updated existing person %s on %s via Modify fallback", employee_number, self.host)
                    return True
                if self.auth_failed:
                    self.last_error = f"HTTP {m_status}: {(m_text or '')[:200]}"
                    return False
                s_status, s_text = await self._request_with_busy_retry(
                    "PUT", "/ISAPI/AccessControl/UserInfo/SetUp?format=json",
                    content=body, headers={"Content-Type": "application/json"},
                )
                if _is_ok_response(s_status, s_text):
                    self.last_error = None
                    self._last_write_monotonic = time.monotonic()
                    logger.info("Updated existing person %s on %s via SetUp fallback", employee_number, self.host)
                    return True
                if self._is_endpoint_unsupported(s_status, s_text):
                    self.last_error = f"HTTP {m_status}: {(m_text or '')[:200]}"
                else:
                    self.last_error = f"HTTP {s_status}: {(s_text or '')[:200]}"
                logger.warning(
                    "Create->Update fallback for %s on %s failed: Modify HTTP %s, SetUp HTTP %s",
                    employee_number, self.host, m_status, s_status,
                )
                return False
            self.last_error = f"HTTP {status}: {(text or '')[:200]}"
            logger.warning("Create person %s on %s: HTTP %s - %s", employee_number, self.host, status, text[:300])
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
            logger.warning("Create person %s on %s error: %s", employee_number, self.host, e)
        return False

    async def update_person(self, employee_number: str, full_name: str,
                            card_number: str | None = None,
                            validity_start: str | None = None,
                            validity_end: str | None = None, **kwargs) -> bool:
        try:
            body = self._user_info_body(employee_number, full_name, card_number, validity_start, validity_end, **kwargs)
            status, text = await self._request_with_busy_retry(
                "PUT", "/ISAPI/AccessControl/UserInfo/Modify?format=json",
                content=body, headers={"Content-Type": "application/json"},
            )
            if _is_ok_response(status, text):
                self.last_error = None
                self._last_write_monotonic = time.monotonic()
                logger.info("Updated person %s on %s", employee_number, self.host)
                return True
            if self.auth_failed:
                self.last_error = f"HTTP {status}: {(text or '')[:200]}"
                return False
            if self._is_endpoint_unsupported(status, text):
                s_status, s_text = await self._request_with_busy_retry(
                    "PUT", "/ISAPI/AccessControl/UserInfo/SetUp?format=json",
                    content=body, headers={"Content-Type": "application/json"},
                )
                if _is_ok_response(s_status, s_text):
                    self.last_error = None
                    self._last_write_monotonic = time.monotonic()
                    logger.info("Updated person %s on %s via SetUp", employee_number, self.host)
                    return True
                if not self._is_endpoint_unsupported(s_status, s_text):
                    self.last_error = f"HTTP {s_status}: {(s_text or '')[:200]}"
                    logger.warning("Update person (SetUp) %s on %s: HTTP %s - %s", employee_number, self.host, s_status, (s_text or "")[:300])
                    return False
            self.last_error = f"HTTP {status}: {(text or '')[:200]}"
            logger.warning("Update person %s on %s: HTTP %s - %s", employee_number, self.host, status, text[:300])
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
            logger.warning("Update person %s on %s error: %s", employee_number, self.host, e)
        return False

    async def delete_person(self, employee_number: str) -> bool:
        try:
            body = {"UserInfoDelCond": {"EmployeeNoList": [{"employeeNo": employee_number}]}}
            status, text = await self._request_with_busy_retry(
                "PUT", "/ISAPI/AccessControl/UserInfo/Delete?format=json",
                content=body, headers={"Content-Type": "application/json"},
            )
            if _is_ok_response(status, text):
                self.last_error = None
                self._last_write_monotonic = time.monotonic()
                logger.info("Deleted person %s on %s", employee_number, self.host)
                return True
            self.last_error = f"HTTP {status}: {(text or '')[:200]}"
            logger.warning("Delete person %s on %s: HTTP %s - %s", employee_number, self.host, status, text[:300])
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
            logger.warning("Delete person %s on %s error: %s", employee_number, self.host, e)
        return False

    @staticmethod
    def _is_endpoint_unsupported(status: int, text: str) -> bool:
        if status in (404, 405, 501):
            return True
        low = (text or "").lower()
        return any(
            tok in low
            for tok in ("notsupport", "badurl", "invalidoperation", "methodnotallowed")
        )

    async def _search_card_by_no(self, card_no: str) -> tuple[bool, list[dict]]:
        """Read-only lookup of CardInfo records by cardNo."""
        s_status, s_text = await self._request(
            "POST",
            "/ISAPI/AccessControl/CardInfo/Search?format=json",
            content={
                "CardInfoSearchCond": {
                    "searchID": "chk_c_" + uuid.uuid4().hex[:10],
                    "searchResultPosition": 0,
                    "maxResults": 10,
                    "CardNoList": [{"cardNo": str(card_no)}],
                }
            },
            headers={"Content-Type": "application/json"},
        )
        if s_status != 200 or not s_text:
            return False, []
        s_data = self._safe_json(s_text) or {}
        s_node = s_data.get("CardInfoSearch", s_data)
        s_cards = s_node.get("CardInfo", []) or []
        if isinstance(s_cards, dict):
            s_cards = [s_cards]
        return True, [c for c in s_cards if isinstance(c, dict)]

    async def _search_user_by_emp(self, emp_no: str) -> tuple[bool, bool]:
        """Read-only check whether employeeNo exists in UserInfo on device."""
        u_status, u_text = await self._request(
            "POST",
            "/ISAPI/AccessControl/UserInfo/Search?format=json",
            content={
                "UserInfoSearchCond": {
                    "searchID": "chk_u_" + uuid.uuid4().hex[:10],
                    "searchResultPosition": 0,
                    "maxResults": 5,
                    "EmployeeNoList": [{"employeeNo": str(emp_no)}],
                }
            },
            headers={"Content-Type": "application/json"},
        )
        if u_status != 200 or not u_text:
            return False, False
        u_data = self._safe_json(u_text) or {}
        u_node = u_data.get("UserInfoSearch", u_data)
        u_list = u_node.get("UserInfo", []) or []
        if isinstance(u_list, dict):
            u_list = [u_list]
        exists = any(
            str(u.get("employeeNo") or "") == str(emp_no)
            for u in u_list if isinstance(u, dict)
        )
        return True, exists

    async def _try_upsert_card_info(
        self,
        body: dict,
        emp_no: str,
        card_no: str,
    ) -> tuple[bool, int, str]:
        """Attempt CardInfo write via SetUp -> Record -> Modify -> verify Search (never touches UserInfo)."""
        # 1) Prefer CardInfo/SetUp (upsert): creates or updates card without ever touching UserInfo.doorRight
        status, text = await self._request_with_busy_retry(
            "PUT", "/ISAPI/AccessControl/CardInfo/SetUp?format=json",
            content=body, headers={"Content-Type": "application/json"},
        )
        if _is_ok_response(status, text):
            self.last_error = None
            self._last_write_monotonic = time.monotonic()
            logger.info("Set card %s (SetUp) for %s on %s", card_no, emp_no, self.host)
            return True, status, text
        if self.auth_failed:
            return False, status, text

        if self._is_endpoint_unsupported(status, text):
            # 2) Fallback to CardInfo/Record when firmware does not implement SetUp
            status, text = await self._request_with_busy_retry(
                "POST", "/ISAPI/AccessControl/CardInfo/Record?format=json",
                content=body, headers={"Content-Type": "application/json"},
            )
            if _is_ok_response(status, text):
                self.last_error = None
                self._last_write_monotonic = time.monotonic()
                logger.info("Set card %s (Record) for %s on %s", card_no, emp_no, self.host)
                return True, status, text
            if self.auth_failed:
                return False, status, text

            if _is_card_already_exist_error(status, text):
                # 3) Card already exists -> update via CardInfo/Modify (never UserInfo/Modify!)
                m_status, m_text = await self._request_with_busy_retry(
                    "PUT", "/ISAPI/AccessControl/CardInfo/Modify?format=json",
                    content=body, headers={"Content-Type": "application/json"},
                )
                if _is_ok_response(m_status, m_text):
                    self.last_error = None
                    self._last_write_monotonic = time.monotonic()
                    logger.info("Set card %s (Modify) for %s on %s", card_no, emp_no, self.host)
                    return True, m_status, m_text
                if self.auth_failed:
                    return False, m_status, m_text
                if self._is_endpoint_unsupported(m_status, m_text):
                    # Firmware lacks both SetUp & Modify; verify card already belongs to this employee
                    s_status, s_text = await self._request(
                        "POST", "/ISAPI/AccessControl/CardInfo/Search?format=json",
                        content={
                            "CardInfoSearchCond": {
                                "searchID": "chk_" + uuid.uuid4().hex[:10],
                                "searchResultPosition": 0,
                                "maxResults": 30,
                                "EmployeeNoList": [{"employeeNo": emp_no}],
                            }
                        },
                        headers={"Content-Type": "application/json"},
                    )
                    if s_status == 200 and s_text:
                        s_data = self._safe_json(s_text) or {}
                        s_node = s_data.get("CardInfoSearch", s_data)
                        s_cards = s_node.get("CardInfo", []) or []
                        if isinstance(s_cards, dict):
                            s_cards = [s_cards]
                        if any(
                            str(c.get("cardNo") or "") == card_no
                            and str(c.get("employeeNo") or "") == emp_no
                            for c in s_cards if isinstance(c, dict)
                        ):
                            self.last_error = None
                            logger.info(
                                "Card %s already assigned to %s on %s (verified via Search)",
                                card_no, emp_no, self.host,
                            )
                            return True, s_status, s_text
                return False, m_status, m_text

        return False, status, text

    async def set_card(
        self,
        employee_number: str,
        card_number: str,
        card_type: str = "normalCard",
        full_name: str | None = None,
        validity_start: str | None = None,
        validity_end: str | None = None,
        *,
        door_rights: list[int] | None = None,
        right_plan: dict[int, str] | None = None,
        plan_template_no: str = "1",
        pin: str | None = None,
        gender: str | None = None,
    ) -> bool:
        try:
            caps = await self.get_card_capabilities()
            if self.auth_failed:
                return False
            if caps["supported"]:
                emp_no = str(employee_number)[:32]
                card_no = str(card_number)
                req_card_type = (card_type or "normalCard").strip() or "normalCard"
                allowed_types = caps.get("card_types") or []
                if allowed_types and req_card_type not in allowed_types:
                    req_card_type = "normalCard" if "normalCard" in allowed_types else allowed_types[0]
                body = {"CardInfo": {
                    "employeeNo": emp_no,
                    "cardNo": card_no,
                    "cardType": req_card_type,
                }}

                ok, status, text = await self._try_upsert_card_info(body, emp_no, card_no)
                if ok:
                    return True
                if self.auth_failed:
                    self.last_error = f"HTTP {status}: {(text or '')[:200]}"
                    return False

                orig_status, orig_text = status, text
                is_check_emp = _is_card_check_employee_error(status, text)
                is_belong_other = _is_card_belong_to_other_error(status, text)
                is_already_exist = _is_card_already_exist_error(status, text)

                if is_check_emp or is_belong_other or is_already_exist:
                    # Diagnose exact cause read-only first:
                    # 1) Card already bound to another employeeNo on device (e.g. DS-K1T320MFWX returns
                    #    HTTP 400 errorCode=1610612759 errorMsg="checkEmployeeNo" when cardNo belongs to
                    #    a previous employee, while DS-K2604T may return cardNoBelongToOther).
                    reclaimed_card = False
                    search_ok, found_cards = await self._search_card_by_no(card_no)
                    if self.auth_failed:
                        self.last_error = f"HTTP {self.last_status_code or 401}: {(self.last_error or '')[:200]}"
                        return False

                    if search_ok:
                        same_owner = any(
                            str(c.get("cardNo") or "") == card_no
                            and str(c.get("employeeNo") or "") == emp_no
                            for c in found_cards
                        )
                        if same_owner:
                            self.last_error = None
                            logger.info(
                                "Card %s already assigned to %s on %s (verified via CardNoList Search)",
                                card_no, emp_no, self.host,
                            )
                            return True
                        other_owners = [
                            str(c.get("employeeNo") or "")
                            for c in found_cards
                            if str(c.get("cardNo") or "") == card_no
                            and str(c.get("employeeNo") or "") != emp_no
                        ]
                        if other_owners:
                            logger.info(
                                "Card %s on %s is currently bound to %s (target %s); "
                                "deleting conflicting card via CardInfo/Delete before re-assigning",
                                card_no, self.host, ",".join(other_owners), emp_no,
                            )
                            if await self.delete_card(other_owners[0] or emp_no, card_no):
                                reclaimed_card = True
                                ok2, st2, txt2 = await self._try_upsert_card_info(body, emp_no, card_no)
                                if ok2:
                                    return True
                                if self.auth_failed:
                                    self.last_error = f"HTTP {st2}: {(txt2 or '')[:200]}"
                                    return False
                                status, text = st2, txt2
                                is_check_emp = _is_card_check_employee_error(status, text)

                    # 2) If still checkEmployeeNo (1610612759), check whether target UserInfo is missing
                    #    on the device (ONLY create UserInfo when Search confirms it is absent, with full
                    #    door_rights + RightPlan so DS-K2604T multi-door permissions are never degraded).
                    if is_check_emp and not self.auth_failed:
                        u_ok, u_exists = await self._search_user_by_emp(emp_no)
                        if self.auth_failed:
                            self.last_error = f"HTTP {self.last_status_code or 401}: {(self.last_error or '')[:200]}"
                            return False
                        if u_ok and not u_exists:
                            logger.info(
                                "Card %s checkEmployeeNo on %s: target user %s missing on device; "
                                "creating UserInfo with full door_rights=%s before retrying card",
                                card_no, self.host, emp_no, door_rights,
                            )
                            created = await self.create_person(
                                emp_no,
                                full_name or emp_no,
                                validity_start=validity_start,
                                validity_end=validity_end,
                                door_rights=door_rights,
                                right_plan=right_plan,
                                plan_template_no=plan_template_no,
                                pin=pin,
                                gender=gender,
                            )
                            if self.auth_failed:
                                return False
                            if created:
                                ok3, st3, txt3 = await self._try_upsert_card_info(body, emp_no, card_no)
                                if ok3:
                                    return True
                                if self.auth_failed:
                                    self.last_error = f"HTTP {st3}: {(txt3 or '')[:200]}"
                                    return False
                                status, text = st3, txt3
                        elif u_ok and u_exists and not reclaimed_card:
                            # User exists on device, yet CardInfo/Search by CardNoList returned nothing/unsupported:
                            # safely try CardInfo/Delete by CardNoList once to clear any stale conflicting record.
                            if await self.delete_card(emp_no, card_no):
                                ok4, st4, txt4 = await self._try_upsert_card_info(body, emp_no, card_no)
                                if ok4:
                                    return True
                                if self.auth_failed:
                                    self.last_error = f"HTTP {st4}: {(txt4 or '')[:200]}"
                                    return False
                                status, text = st4, txt4

                    # Preserve the clearest original error when recovery endpoints were unsupported
                    if self._is_endpoint_unsupported(status, text):
                        status, text = orig_status, orig_text

                # Never fall through to UserInfo/Modify when CardInfo API is supported
                self.last_error = f"HTTP {status}: {(text or '')[:200]}"
                logger.warning(
                    "CardInfo set_card %s for %s on %s failed: HTTP %s - %s",
                    card_no, emp_no, self.host, status, (text or "")[:300],
                )
                return False

            # Legacy fallback: firmware without CardInfo API that only accepts cardNo inside UserInfo
            body = self._user_info_body(
                employee_number,
                full_name or employee_number,
                card_number=card_number,
                validity_start=validity_start,
                validity_end=validity_end,
                door_rights=door_rights,
                right_plan=right_plan,
                plan_template_no=plan_template_no,
                pin=pin,
                gender=gender,
            )
            status, text = await self._request_with_busy_retry(
                "PUT", "/ISAPI/AccessControl/UserInfo/Modify?format=json",
                content=body, headers={"Content-Type": "application/json"},
            )
            if _is_ok_response(status, text):
                self.last_error = None
                self._last_write_monotonic = time.monotonic()
                logger.info("Set card %s (UserInfo fallback) for %s on %s", card_number, employee_number, self.host)
                return True
            self.last_error = f"HTTP {status}: {(text or '')[:200]}"
            logger.warning("Set card %s for %s on %s failed: HTTP %s - %s",
                           card_number, employee_number, self.host, status, text[:300])
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
            logger.warning("Set card %s for %s on %s error: %s", card_number, employee_number, self.host, e)
        return False

    async def delete_card(self, employee_number: str, card_number: str | None = None) -> bool:
        try:
            cond: dict = {}
            if card_number:
                cond["CardNoList"] = [{"cardNo": str(card_number)}]
            else:
                cond["EmployeeNoList"] = [{"employeeNo": str(employee_number)}]
            status, text = await self._request_with_busy_retry(
                "PUT", "/ISAPI/AccessControl/CardInfo/Delete?format=json",
                content={"CardInfoDelCond": cond}, headers={"Content-Type": "application/json"},
            )
            if _is_ok_response(status, text):
                self._last_write_monotonic = time.monotonic()
                logger.info("Deleted card %s for %s on %s", card_number, employee_number, self.host)
                return True
            logger.warning("Delete card %s for %s on %s: HTTP %s - %s",
                           card_number, employee_number, self.host, status, text[:300])
        except Exception as e:
            logger.warning("Delete card %s for %s on %s error: %s", card_number, employee_number, self.host, e)
        return False

    async def upload_face_detailed(self, employee_number: str, image_bytes: bytes = b"",
                                   face_url: str | None = None, filename: str = "face.jpg",
                                   content_type: str = "image/jpeg") -> dict:
        caps = await self.get_fdlib_capabilities()
        if not caps["supported"]:
            return {"ok": False, "skipped": True, "message": "FDLib not supported on device"}
        if not image_bytes and not face_url:
            return {"ok": False, "skipped": True, "message": "No face image data"}
        try:
            record: dict = {
                "faceLibType": "blackFD",
                "FDID": "1",
                "FPID": str(employee_number)[:32],
            }
            if face_url:
                record["faceURL"] = face_url
            files = {
                "FaceDataRecord": (None, json.dumps(record), "application/json"),
            }
            if image_bytes:
                files["img"] = (filename, image_bytes, content_type)
            status, text = await self._request_with_busy_retry(
                "POST", "/ISAPI/Intelligent/FDLib/FDSetUp?format=json",
                files=files,
            )
            if _is_ok_response(status, text):
                self._last_write_monotonic = time.monotonic()
                logger.info("Uploaded face for %s on %s", employee_number, self.host)
                return {"ok": True, "skipped": False, "message": "Face uploaded"}
            logger.warning("Upload face %s on %s: HTTP %s - %s", employee_number, self.host, status, text[:300])
            return {"ok": False, "skipped": False, "message": f"HTTP {status}: {text[:200]}"}
        except Exception as e:
            logger.warning("Upload face %s on %s error: %s", employee_number, self.host, e)
            return {"ok": False, "skipped": False, "message": str(e)}

    async def upload_face(self, employee_number: str, image_bytes: bytes = b"", face_url: str | None = None) -> bool:
        res = await self.upload_face_detailed(employee_number, image_bytes, face_url)
        return bool(res.get("ok"))

    async def delete_face(self, employee_number: str) -> bool:
        try:
            caps = await self.get_fdlib_capabilities()
            if not caps["supported"]:
                return False
            body = {"FaceDataDelCond": {"employeeNo": employee_number}}
            status, text = await self._request_with_busy_retry(
                "POST", "/ISAPI/Intelligent/FDLib/FaceDataRecord?format=json",
                content=body, headers={"Content-Type": "application/json"},
            )
            if _is_ok_response(status, text):
                self._last_write_monotonic = time.monotonic()
                logger.info("Deleted face for %s on %s", employee_number, self.host)
                return True
            logger.warning("Delete face %s on %s: HTTP %s - %s", employee_number, self.host, status, text[:300])
        except Exception as e:
            logger.warning("Delete face %s on %s error: %s", employee_number, self.host, e)
        return False

    async def set_validity(self, employee_number: str, start: str | None, end: str | None) -> bool:
        return await self.update_person(employee_number, "", validity_start=start, validity_end=end)

    # ---------- Door control ----------
    async def remote_door_control(self, door_no: int = 1, cmd: str = "open") -> dict:
        caps = await self.get_remote_door_capabilities()
        if not caps["supported"]:
            return {"ok": False, "supported": False, "message": "RemoteControlDoor not supported on device"}
        door_no = int(door_no)
        if door_no < caps["door_min"] or door_no > caps["door_max"]:
            return {"ok": False, "supported": True,
                    "message": f"Door {door_no} out of range {caps['door_min']}..{caps['door_max']}"}
        if cmd not in caps["commands"]:
            return {"ok": False, "supported": True, "message": f"Command {cmd} not supported (allowed: {', '.join(caps['commands'])})"}
        bodies = [
            ('application/xml',
             '<?xml version="1.0" encoding="UTF-8"?><RemoteControlDoor version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema"><cmd>%s</cmd></RemoteControlDoor>' % cmd),
            ('application/xml',
             '<?xml version="1.0" encoding="UTF-8"?><RemoteControlDoor xmlns="http://www.isapi.org/ver20/XMLSchema"><cmd>%s</cmd></RemoteControlDoor>' % cmd),
        ]
        last_error = ""
        for ctype, body in bodies:
            try:
                status, text = await self._request(
                    "PUT", f"/ISAPI/AccessControl/RemoteControl/door/{door_no}",
                    content=body, headers={"Content-Type": ctype}, timeout=max(self.timeout, 8.0),
                )
                if status == 200:
                    logger.info("Door control %s cmd=%s door=%s", self.host, cmd, door_no)
                    return {"ok": True, "supported": True, "message": f"Door {door_no}: {cmd} OK"}
                last_error = f"HTTP {status}: {text[:200]}"
                logger.warning("Door control %s door %s: %s", self.host, door_no, last_error)
            except Exception as e:
                last_error = str(e)
                logger.warning("Door control %s door %s error: %s", self.host, door_no, e)
        return {"ok": False, "supported": True, "message": last_error or "Door control failed"}

    async def unlock_door(self, door_no: int = 1) -> dict:
        return await self.remote_door_control(door_no, "open")

    # ---------- Events ----------
    async def fetch_events_raw(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        max_events: int = 5000,
        major: int = 5,
        max_pages: int | None = None,
        page_pacing_delay: float = 0.0,
    ) -> list[dict]:
        events: list[dict] = []
        self.last_error = None
        self.events_truncated = False
        try:
            caps = await self.get_event_capabilities()
            if self.auth_failed or not caps["supported"]:
                self.last_error = self.last_error or "AcsEvent unavailable"
                return []
            # Keep-Alive persistent connection + shared DigestAuth is used by default;
            # single-write fallback still activates automatically if an older firmware resets POSTs.
            page_size = max(1, min(int(caps["max_results"] or 5), 30))
            if end_time is None:
                end_time = datetime.now(timezone.utc) + timedelta(minutes=5)
            if start_time is None:
                start_time = end_time - timedelta(days=1)
            start_s = self._format_event_time(start_time)
            end_s = self._format_event_time(end_time)
            search_id = "evt_" + uuid.uuid4().hex[:12]
            position = 0
            shared_st = self._get_shared_state()
            effective_major = int(major) if major is not None else 5
            if (
                shared_st is not None
                and shared_st.preferred_event_major is not None
                and effective_major == 5
            ):
                effective_major = int(shared_st.preferred_event_major)
            limit = max(1, int(max_events or 5000))
            effective_max_pages = (
                max(1, int(max_pages)) if max_pages is not None else max(1000, limit)
            )
            for page_idx in range(effective_max_pages):
                if page_idx > 0 and page_pacing_delay > 0:
                    await asyncio.sleep(page_pacing_delay)
                page_timeout = max(self.timeout, 20.0) if position == 0 else max(self.timeout, 12.0)
                body = {
                    "AcsEventCond": {
                        "searchID": search_id,
                        "searchResultPosition": position,
                        "maxResults": page_size,
                        "major": effective_major,
                        "minor": 0,
                        "startTime": start_s,
                        "endTime": end_s,
                    }
                }
                status, text = 0, ""
                last_exc: Exception | None = None
                for attempt in range(3):
                    if self.auth_failed:
                        break
                    try:
                        status, text = await self._request(
                            "POST", "/ISAPI/AccessControl/AcsEvent?format=json",
                            content=body, headers={"Content-Type": "application/json"},
                            timeout=page_timeout,
                        )
                        last_exc = None
                        if status == 200 or status == 401 or (400 <= status < 500):
                            break
                    except Exception as e:
                        last_exc = e
                    if attempt < 2 and not self.auth_failed:
                        await asyncio.sleep(0.2 * (attempt + 1))
                # Safe fallback: if a firmware rejects major=5 with HTTP 400 on page 0, retry with major=0
                if (
                    last_exc is None
                    and status == 400
                    and position == 0
                    and effective_major != 0
                    and not self.auth_failed
                ):
                    effective_major = 0
                    body["AcsEventCond"]["major"] = 0
                    body["AcsEventCond"]["searchID"] = "evt_" + uuid.uuid4().hex[:12]
                    try:
                        status, text = await self._request(
                            "POST", "/ISAPI/AccessControl/AcsEvent?format=json",
                            content=body, headers={"Content-Type": "application/json"},
                            timeout=page_timeout,
                        )
                        if status == 200 and shared_st is not None:
                            shared_st.preferred_event_major = 0
                    except Exception as e:
                        last_exc = e
                if last_exc is not None:
                    self.last_error = f"{type(last_exc).__name__}: {last_exc}" if str(last_exc) else type(last_exc).__name__
                    logger.warning("Fetch events %s page %d error: %s", self.host, position, self.last_error)
                    break
                if self.auth_failed or status == 401:
                    self.last_error = f"HTTP {status or 401}"
                    break
                if status != 200:
                    self.last_error = f"HTTP {status}: {text[:120]}"
                    logger.warning("Fetch events %s: HTTP %s - %s", self.host, status, text[:200])
                    break
                data = load_event_json(text)
                search = data.get("AcsEvent", data)
                if not isinstance(search, dict) or not any(
                    key in search for key in ("InfoList", "totalMatches", "numOfMatches")
                ):
                    raise ValueError("Malformed AcsEvent response")
                page = search.get("InfoList", []) or []
                if isinstance(page, dict):
                    page = [page]
                if not isinstance(page, list) or not all(isinstance(row, dict) for row in page):
                    raise ValueError("Invalid AcsEvent list")
                if int(search.get("numOfMatches", len(page))) != len(page):
                    raise ValueError("Inconsistent AcsEvent page length")
                events.extend(page)
                total = int(search.get("totalMatches") or 0)
                state = search.get("responseStatusStrg", "")
                position += len(page)
                state = str(state).strip().upper()
                if state not in ("", "OK", "MORE", "NO MATCH", "NOMATCH"):
                    raise ValueError("Unexpected AcsEvent search status")
                more = total > position or (not total and state == "MORE")
                if more and not page:
                    raise ValueError("Incomplete AcsEvent page")
                if len(events) >= limit or page_idx + 1 == effective_max_pages:
                    self.events_truncated = more or len(events) > limit or (
                        not total and not state and len(page) >= page_size
                    )
                    events = events[:limit]
                    break
                if not more and _should_stop_pagination(page, state, total, position, page_size):
                    break
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
            logger.warning("Fetch events %s error: %s", self.host, self.last_error)
        return events

    @staticmethod
    def _format_event_time(dt: datetime) -> str:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        tz_name = (getattr(settings, "timezone", None) or "").strip()
        if tz_name:
            try:
                dt = dt.astimezone(ZoneInfo(tz_name))
            except Exception:
                dt = dt.astimezone(timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat(timespec="seconds")

    async def fetch_events(self, last_event_id: str | None = None) -> list[DeviceEvent]:
        """Legacy adapter method: returns access-granted events (minor 38/75) as DeviceEvent."""
        events: list[DeviceEvent] = []
        try:
            search_id = "poll_" + uuid.uuid4().hex[:8]
            caps = await self.get_event_capabilities()
            if self.auth_failed or not caps["supported"]:
                return events
            page_size = max(1, min(int(caps["max_results"] or 5), 30))
            end = datetime.now(timezone.utc) + timedelta(minutes=5)
            start = end - timedelta(days=7)
            status, text = await self._request(
                "POST", "/ISAPI/AccessControl/AcsEvent?format=json",
                content={"AcsEventCond": {
                    "searchID": search_id, "searchResultPosition": 0, "maxResults": page_size,
                    "major": 0, "minor": 0,
                    "startTime": self._format_event_time(start),
                    "endTime": self._format_event_time(end)}},
                headers={"Content-Type": "application/json"},
            )
            if status != 200:
                return events
            data = load_event_json(text)
            total = int(data.get("AcsEvent", {}).get("totalMatches", 0) or 0)
            position = max(0, total - page_size)
            while position < total:
                body = {"AcsEventCond": {
                    "searchID": search_id, "searchResultPosition": position, "maxResults": page_size,
                    "major": 0, "minor": 0,
                    "startTime": self._format_event_time(start),
                    "endTime": self._format_event_time(end)}}
                status, text = await self._request(
                    "POST", "/ISAPI/AccessControl/AcsEvent?format=json",
                    content=body, headers={"Content-Type": "application/json"},
                )
                if status != 200:
                    break
                page_data = load_event_json(text)
                search = page_data.get("AcsEvent", page_data)
                info_list = search.get("InfoList", []) or []
                if isinstance(info_list, dict):
                    info_list = [info_list]
                if not info_list:
                    break
                for item in info_list:
                    emp_no = item.get("employeeNoString") or item.get("employeeNo", "")
                    minor = int(item.get("minor", 0) or 0)
                    if not emp_no or minor not in (38, 75):
                        continue
                    major = int(item.get("major", 0) or 0)
                    events.append(DeviceEvent(
                        employee_number=str(emp_no),
                        event_type=f"access_{major}_{minor}",
                        method=item.get("currentVerifyMode", "unknown"),
                        timestamp=item.get("time", datetime.now(timezone.utc).isoformat()),
                        device_serial=self.serial,
                        event_id=f"{self.serial}:{item.get('serialNo', 0)}",
                    ))
                position += len(info_list)
                state = search.get("responseStatusStrg", "")
                if _should_stop_pagination(info_list, state, total, position, page_size):
                    break
        except Exception as e:
            logger.warning("Legacy fetch_events %s error: %s", self.host, e)
        return events

"""Unit & integration tests for Hikvision DS-K1F820-F USB Fingerprint SDK V2.2.1 integration."""

from __future__ import annotations

import base64
import ctypes
import re
import shutil
import socket
import struct
import sys
import urllib.request
import json
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import delete

from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.audit_log import AuditLog
from app.models.user import User
from tools import dsk1f820_local_bridge as bridge

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DRIVERS_DIR = PROJECT_ROOT / "drivers" / "dsk1f820f"


def _uid() -> str:
    return uuid.uuid4().hex[:8]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_packaged_sdk_pe_arch_and_native_x64_load():
    """Bundled FPModule_SDK_x64.dll loads cleanly on 64-bit Python with 0 WinError 193."""
    x64_dll = DRIVERS_DIR / "FPModule_SDK_x64.dll"
    x86_dll = DRIVERS_DIR / "FPModule_SDK_x86.dll"
    header = DRIVERS_DIR / "FPModule_SDK.h"

    assert x64_dll.is_file()
    assert x86_dll.is_file()
    assert header.is_file()

    assert bridge.get_pe_arch(x64_dll) == "x64"
    assert bridge.get_pe_arch(x86_dll) == "x86"

    info = bridge.resolve_sdk_dll()
    assert info["path"] is not None
    assert info["arch"] == bridge.get_python_arch()
    assert info["cross_arch_fallback"] is False

    if sys.platform == "win32" and bridge.get_python_arch() == "x64":
        assert info["path"].name == "FPModule_SDK_x64.dll"
        sdk = bridge._load_native_sdk(x64_dll)
        buf = ctypes.create_string_buffer(64)
        ret = int(sdk.FPModule_GetSDKVersion(buf))
        assert ret == bridge.FP_SUCCESS
        ver = buf.value.decode("ascii", errors="replace").strip()
        assert "V2.2.1" in ver
        assert bridge.get_sdk_version(x64_dll) == ver


def test_mixed_arch_folder_prefers_matching_pe_arch_no_winerror_193(tmp_path):
    """When a legacy 32-bit FPModule_SDK.dll sits beside FPModule_SDK_x64.dll, x64 Python selects x64."""
    shutil.copy2(DRIVERS_DIR / "FPModule_SDK_x86.dll", tmp_path / "FPModule_SDK.dll")
    shutil.copy2(DRIVERS_DIR / "FPModule_SDK_x64.dll", tmp_path / "FPModule_SDK_x64.dll")

    assert bridge.get_pe_arch(tmp_path / "FPModule_SDK.dll") == "x86"
    assert bridge.get_pe_arch(tmp_path / "FPModule_SDK_x64.dll") == "x64"

    resolved = bridge.resolve_sdk_dll(explicit_dir=str(tmp_path))
    assert resolved["arch"] == bridge.get_python_arch()
    assert resolved["cross_arch_fallback"] is False
    if bridge.get_python_arch() == "x64":
        assert resolved["path"].name == "FPModule_SDK_x64.dll"
        ver = bridge.get_sdk_version(resolved["path"])
        assert ver and "V2.2.1" in ver


@pytest.mark.skipif(
    sys.platform != "win32" or bridge.get_python_arch() != "x64" or bridge.find_csc_exe() is None,
    reason="Requires Windows x64 Python with .NET Framework csc.exe",
)
def test_x86_only_folder_uses_csc_cross_arch_fallback(tmp_path):
    """If only a 32-bit FPModule_SDK.dll is present on 64-bit Python, csc.exe /platform:x86 helper works."""
    only_x86 = tmp_path / "FPModule_SDK.dll"
    shutil.copy2(DRIVERS_DIR / "FPModule_SDK_x86.dll", only_x86)

    resolved = bridge.resolve_sdk_dll(explicit_dir=str(tmp_path))
    assert resolved["path"] == only_x86
    assert resolved["arch"] == "x86"
    assert resolved["cross_arch_fallback"] is True

    ver = bridge.get_sdk_version(only_x86, cross_arch_fallback=True)
    assert ver is not None
    assert "V2.2.1" in ver


def test_bmp_conversion_256x360_vertical_flip_and_header():
    """raw_image_to_bmp_bytes produces a valid 1078 + 256*360 8-bit grayscale BMP."""
    w, h = bridge.FP_IMAGE_WIDTH, bridge.FP_IMAGE_HEIGHT
    # First row all 0x11, last row all 0xEE
    raw = (b"\x11" * w) + (b"\x55" * (w * (h - 2))) + (b"\xEE" * w)
    bmp = bridge.raw_image_to_bmp_bytes(raw, w, h)
    assert len(bmp) == bridge.FP_BMP_HEADER + w * h
    assert bmp[:2] == b"BM"
    file_size, _, _, offset = struct.unpack_from("<IHHI", bmp, 2)
    assert file_size == len(bmp)
    assert offset == bridge.FP_BMP_HEADER
    bi_w, bi_h, planes, bpp = struct.unpack_from("<IIHH", bmp, 18)
    assert (bi_w, bi_h, planes, bpp) == (w, h, 1, 8)
    # Bottom-up BMP: first pixel row in BMP must equal last pixel row of raw (0xEE)
    assert bmp[bridge.FP_BMP_HEADER : bridge.FP_BMP_HEADER + w] == b"\xEE" * w
    assert bmp[-w:] == b"\x11" * w

    data_url = bridge.raw_image_to_bmp_data_url(raw, w, h)
    assert data_url.startswith("data:image/bmp;base64,")
    assert base64.b64decode(data_url.split(",", 1)[1]) == bmp


class _FakeHikSDK:
    """In-memory mock of FPModule_SDK.h V2.2.1 C ABI for deterministic enrollment testing."""

    def __init__(self, *, open_ret: int = 0, enroll_ret: int = 0, quality: int = 87):
        self.open_ret = open_ret
        self.enroll_ret = enroll_ret
        self.quality = quality
        self.opened = False
        self.closed = False
        self.timeout_set: int | None = None
        self.collect_times_set: int | None = None
        self.callback = None
        self.enroll_arg_len: int | None = None

    def FPModule_OpenDevice(self) -> int:
        if self.open_ret == 0:
            self.opened = True
        return self.open_ret

    def FPModule_CloseDevice(self) -> int:
        self.closed = True
        return 0

    def FPModule_SetTimeout(self, seconds: int) -> int:
        self.timeout_set = seconds
        return 0

    def FPModule_SetCollectTimes(self, times: int) -> int:
        self.collect_times_set = times
        return 0

    def FPModule_InstallMessageHandler(self, cb) -> int:
        self.callback = cb
        return 0

    def FPModule_FpEnroll(self, buf) -> int:
        self.enroll_arg_len = len(buf)
        if self.callback is not None:
            # Emit realistic 3-press callback sequence + 256x360 image
            self.callback(bridge.FP_MSG_PRESS_FINGER, 0)
            step_val = ctypes.c_int(1)
            self.callback(bridge.FP_MSG_ENROLL_TIME, ctypes.addressof(step_val))

            pixels = (ctypes.c_ubyte * (256 * 360))(*([128] * (256 * 360)))
            img_data = bridge.FP_IMAGE_DATA(
                dwWidth=256,
                dwHeight=360,
                pbyImage=ctypes.addressof(pixels),
            )
            self.callback(bridge.FP_MSG_CAPTURED_IMAGE, ctypes.addressof(img_data))
            self.callback(bridge.FP_MSG_RISE_FINGER, 0)

            step_val.value = 2
            self.callback(bridge.FP_MSG_ENROLL_TIME, ctypes.addressof(step_val))
            step_val.value = 3
            self.callback(bridge.FP_MSG_ENROLL_TIME, ctypes.addressof(step_val))

        if self.enroll_ret == 0:
            template = bytes((i % 251) + 1 for i in range(bridge.FP_FTP_MAX))
            ctypes.memmove(buf, template, bridge.FP_FTP_MAX)
        return self.enroll_ret

    def FPModule_GetQuality(self, buf) -> int:
        return self.quality


def test_mock_sdk_512_byte_enrollment_bmp_preview_and_error_codes():
    """Verify exact 512-byte template (684 Base64 chars), BMP preview, quality, and error codes 1/2/3/5."""
    fake_ok = _FakeHikSDK(open_ret=0, enroll_ret=0, quality=91)
    res = bridge._enroll_with_sdk_object(
        sdk=fake_ok,
        dll_path=DRIVERS_DIR / "FPModule_SDK_x64.dll",
        sdk_arch="x64",
        sdk_version="FPModuleSDK_Win_x64_V2.2.1_Build200227",
        timeout=20,
        collect_times=3,
    )
    assert res["ok"] is True
    assert fake_ok.opened is True
    assert fake_ok.closed is True
    assert fake_ok.timeout_set == 20
    assert fake_ok.collect_times_set == 3
    assert fake_ok.enroll_arg_len == 512
    assert res["template_bytes"] == 512
    assert len(res["template_data"]) == 684
    assert len(base64.b64decode(res["template_data"])) == 512
    assert res["quality"] == 91
    assert res["image_data_url"] is not None
    assert res["image_data_url"].startswith("data:image/bmp;base64,")
    bmp_bytes = base64.b64decode(res["image_data_url"].split(",", 1)[1])
    assert len(bmp_bytes) == 1078 + 256 * 360

    # OpenDevice failure (code 1 = FP_CONNECTION_ERR)
    fake_conn = _FakeHikSDK(open_ret=bridge.FP_CONNECTION_ERR)
    r1 = bridge._enroll_with_sdk_object(fake_conn, None, "x64", "V2.2.1", 20, 3)
    assert r1["ok"] is False and r1["error_code"] == 1
    assert "cáp USB" in r1["message"]

    # Enrollment errors: 2 (timeout), 3 (enroll fail), 5 (extract fail)
    for code, expected_kw in (
        (bridge.FP_TIMEOUT, "Hết thời gian"),
        (bridge.FP_ENROLL_FAIL, "chưa khớp"),
        (bridge.FP_EXTRACT_FAIL, "trích xuất"),
    ):
        fake_err = _FakeHikSDK(open_ret=0, enroll_ret=code)
        r_err = bridge._enroll_with_sdk_object(fake_err, None, "x64", "V2.2.1", 20, 3)
        assert r_err["ok"] is False
        assert r_err["error_code"] == code
        assert expected_kw in r_err["message"]
        assert fake_err.closed is True


def test_background_threaded_bridge_http_health_and_status():
    """start_bridge_in_background serves /health and /status with CORS and shuts down cleanly."""
    port = _free_port()
    handle = bridge.start_bridge_in_background("127.0.0.1", port)
    assert handle is not None
    try:
        assert bridge.is_bridge_port_listening("127.0.0.1", port) is True
        for path in ("/health", "/status"):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3) as resp:
                assert resp.status == 200
                assert resp.headers.get("Access-Control-Allow-Origin") == "*"
                payload = json.loads(resp.read().decode("utf-8"))
                assert payload["ok"] is True
                assert payload["sdk_available"] is True
                assert payload["sdk_arch"] == bridge.get_python_arch()
                assert "capturing" in payload
                assert "enroll_step" in payload
                assert "collect_times" in payload
    finally:
        bridge.stop_bridge_server(handle)
    assert bridge.is_bridge_port_listening("127.0.0.1", port) is False


@pytest.mark.asyncio
async def test_usb_status_endpoint_local_capture_and_ui_default_mode(db, monkeypatch):
    """GET /persons/new defaults Mode: Local (checked), /usb-status returns 200, and capture mode=local works."""
    hr = User(
        username=f"usb_hr_{_uid()}",
        password_hash=hash_password("Passw0rd!"),
        role="HR",
        is_active=True,
    )
    db.add(hr)
    await db.flush()

    csrf = "csrf_" + _uid()
    cookies = {
        "access_token": create_access_token({"sub": hr.username}),
        "csrf_token": csrf,
    }
    csrf_hdr = {"X-CSRF-Token": csrf}

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1) GET /api/v1/persons/fingerprints/usb-status -> HTTP 200
            r_st = await client.get("/api/v1/persons/fingerprints/usb-status", cookies=cookies)
            assert r_st.status_code == 200
            st = r_st.json()
            assert st["ok"] is True
            assert st["sdk_available"] is True
            assert st["sdk_arch"] == bridge.get_python_arch()
            assert st["sdk_version"] and "V2.2.1" in st["sdk_version"]
            assert st["capturing"] is False
            assert st["collect_times"] == 3
            assert st["bridge_auto_start"] is True
            assert st["bridge_port"] == 18820

            # 2) GET /persons/new renders Mode: Local checked by default
            r_html = await client.get("/persons/new", cookies=cookies)
            assert r_html.status_code == 200
            html = r_html.text
            m_local = re.search(r'<input[^>]*id="fpModeLocal"[^>]*>', html)
            m_reader = re.search(r'<input[^>]*id="fpModeReader"[^>]*>', html)
            assert m_local is not None and "checked" in m_local.group(0)
            assert m_reader is not None and "checked" not in m_reader.group(0)
            assert "DS_K1F820_F" in html
            assert "/api/v1/persons/fingerprints/usb-status" in html

            # 3) POST /api/v1/persons/fingerprints/capture with mode='local' delegates non-blocking
            tpl_b64 = base64.b64encode(b"\x42" * 512).decode("ascii")
            monkeypatch.setattr(
                bridge,
                "capture_local_usb_fingerprint",
                lambda explicit_dir=None, timeout=20, collect_times=3: {
                    "ok": True,
                    "sdk_available": True,
                    "sdk_arch": "x64",
                    "template_data": tpl_b64,
                    "template_bytes": 512,
                    "quality": 93,
                    "collect_times": collect_times,
                    "source_device": "DS_K1F820_F (USB)",
                    "message": "Thu vân tay thành công từ DS-K1F820-F (Chất lượng 93/100)",
                },
            )
            r_cap = await client.post(
                "/api/v1/persons/fingerprints/capture",
                cookies=cookies,
                headers=csrf_hdr,
                json={"mode": "local", "finger_no": 1, "timeout": 20, "collect_times": 3},
            )
            assert r_cap.status_code == 200
            cap = r_cap.json()
            assert cap["ok"] is True
            assert len(cap["template_data"]) == 684
            assert cap["quality"] == 93
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AuditLog).where(AuditLog.actor == hr.username))
        await db.execute(delete(User).where(User.id == hr.id))
        await db.commit()

"""Local USB Bridge for Hikvision DS-K1F820-F Fingerprint Recorder.

Runs a lightweight HTTP server on http://127.0.0.1:18820 with CORS enabled so the
Hik Access web UI can capture fingerprint templates directly from a workstation's
USB DS-K1F820-F reader using Hikvision's FPModule_SDK.dll.

Usage (on the Windows PC with DS-K1F820-F plugged into USB):
    1. Copy Hikvision FPModule_SDK.dll (matching Python bitness: 64-bit or 32-bit)
       into: drivers/dsk1f820f/
       (or set environment variable HIK_FP_SDK_DLL to its full path).
    2. Run:
       python tools\\dsk1f820_local_bridge.py
    3. Open Hik Access Web -> Persons -> Add / Edit -> Credential -> Fingerprint (+)
       -> Mode: Local (DS_K1F820_F) -> Start.
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18820
TEMPLATE_BUF_SIZE = 1024


def find_sdk_dll(explicit_dir: str | None = None) -> Path | None:
    """Locate FPModule_SDK.dll from env var or standard driver directories."""
    env_path = (os.environ.get("HIK_FP_SDK_DLL") or "").strip()
    if env_path and Path(env_path).is_file():
        return Path(env_path)

    candidates: list[Path] = []
    if explicit_dir:
        candidates.append(Path(explicit_dir) / "FPModule_SDK.dll")
    repo_root = Path(__file__).resolve().parent.parent
    candidates.extend([
        repo_root / "drivers" / "dsk1f820f" / "FPModule_SDK.dll",
        Path.cwd() / "drivers" / "dsk1f820f" / "FPModule_SDK.dll",
        Path.cwd() / "FPModule_SDK.dll",
    ])
    for path in candidates:
        if path.is_file():
            return path
    return None


def capture_local_usb_fingerprint(
    explicit_dir: str | None = None,
    timeout: int = 15,
) -> dict[str, Any]:
    """Capture a single fingerprint template from USB DS-K1F820-F via FPModule_SDK.dll.

    Returns a structured dict {ok, sdk_available, sdk_path, template_data, quality, source_device, message}.
    """
    dll_path = find_sdk_dll(explicit_dir)
    if dll_path is None:
        return {
            "ok": False,
            "sdk_available": False,
            "sdk_path": None,
            "message": (
                "Chưa tìm thấy FPModule_SDK.dll của đầu đọc USB DS-K1F820-F "
                "(đặt file DLL vào thư mục drivers/dsk1f820f/ "
                "hoặc chọn chế độ Card Reader qua thiết bị chấm công/kiểm soát cửa hỗ trợ vân tay)."
            ),
        }

    try:
        dll_dir = str(dll_path.parent)
        if hasattr(os, "add_dll_directory"):
            os.add_dll_directory(dll_dir)
        sdk = ctypes.WinDLL(str(dll_path))
    except OSError as e:
        return {
            "ok": False,
            "sdk_available": False,
            "sdk_path": str(dll_path),
            "message": (
                f"Không nạp được {dll_path.name}: {e}. "
                "Kiểm tra kiến trúc 32-bit/64-bit của Python khớp với FPModule_SDK.dll."
            ),
        }

    open_fn = getattr(sdk, "FPModule_OpenDevice", None)
    close_fn = getattr(sdk, "FPModule_CloseDevice", None)
    enroll_fn = getattr(sdk, "FPModule_FpEnroll", None) or getattr(sdk, "FPModule_GetTemplate", None)
    if open_fn is None or enroll_fn is None:
        return {
            "ok": False,
            "sdk_available": True,
            "sdk_path": str(dll_path),
            "message": "FPModule_SDK.dll thiếu hàm FPModule_OpenDevice hoặc FPModule_FpEnroll.",
        }

    opened = False
    try:
        ret_open = int(open_fn())
        if ret_open != 0:
            return {
                "ok": False,
                "sdk_available": True,
                "sdk_path": str(dll_path),
                "message": f"Không mở được thiết bị USB DS-K1F820-F (mã lỗi SDK={ret_open}). Kiểm tra cáp USB và driver.",
            }
        opened = True

        buf = ctypes.create_string_buffer(TEMPLATE_BUF_SIZE)
        tpl_len = ctypes.c_int(TEMPLATE_BUF_SIZE)
        # Standard Hikvision FPModule_FpEnroll(unsigned char *pTemplate, int *pLen) or (buf, &len, timeout)
        try:
            ret = int(enroll_fn(buf, ctypes.byref(tpl_len)))
        except TypeError:
            ret = int(enroll_fn(buf, ctypes.byref(tpl_len), ctypes.c_int(int(timeout or 15))))

        if ret != 0 or tpl_len.value <= 0:
            return {
                "ok": False,
                "sdk_available": True,
                "sdk_path": str(dll_path),
                "message": f"Thu vân tay USB không thành công (mã lỗi SDK={ret}). Hãy đặt ngón tay rõ lên cảm biến và thử lại.",
            }

        raw_bytes = buf.raw[: tpl_len.value]
        template_b64 = base64.b64encode(raw_bytes).decode("ascii")
        return {
            "ok": True,
            "sdk_available": True,
            "sdk_path": str(dll_path),
            "template_data": template_b64,
            "quality": 90,
            "source_device": "DS_K1F820_F (USB)",
            "message": "Thu vân tay thành công từ DS-K1F820-F",
        }
    except Exception as e:
        return {
            "ok": False,
            "sdk_available": True,
            "sdk_path": str(dll_path),
            "message": f"Lỗi khi thu vân tay USB DS-K1F820-F: {e}",
        }
    finally:
        if opened and close_fn is not None:
            try:
                close_fn()
            except Exception:
                pass


class _BridgeHandler(BaseHTTPRequestHandler):
    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._send_cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?")[0] in ("/", "/health"):
            dll_path = find_sdk_dll()
            self._send_json(200, {
                "ok": True,
                "device": "DS_K1F820_F",
                "sdk_available": dll_path is not None,
                "sdk_path": str(dll_path) if dll_path else None,
            })
            return
        self._send_json(404, {"ok": False, "message": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.split("?")[0] != "/capture":
            self._send_json(404, {"ok": False, "message": "Not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        body_raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(body_raw.decode("utf-8"))
        except Exception:
            body = {}
        timeout = int(body.get("timeout") or 15)
        result = capture_local_usb_fingerprint(timeout=timeout)
        self._send_json(200 if result.get("ok") else 400, result)

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stdout.write(f"[DS-K1F820-F Bridge] {self.address_string()} - {fmt % args}\n")
        sys.stdout.flush()


def main() -> None:
    host = os.environ.get("HIK_FP_BRIDGE_HOST", DEFAULT_HOST)
    port = int(os.environ.get("HIK_FP_BRIDGE_PORT", str(DEFAULT_PORT)))
    dll = find_sdk_dll()
    print(f"Hikvision DS-K1F820-F Local Bridge listening on http://{host}:{port}")
    print(f"FPModule_SDK.dll: {dll if dll else 'NOT FOUND (put DLL into drivers/dsk1f820f/)'}")
    server = HTTPServer((host, port), _BridgeHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBridge stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

"""Local USB Bridge for Hikvision DS-K1F820-F Fingerprint Recorder.

Integrates Hikvision FPModule_SDK V2.2.1 (64-bit & 32-bit Windows DLLs) with:
- Automatic PE architecture inspection (0x8664=x64, 0x014C=x86) to match Python
  bitness and eliminate WinError 193 even if an old 32-bit FPModule_SDK.dll is
  present alongside FPModule_SDK_x64.dll.
- Automatic cross-arch x86 helper fallback compiled via .NET Framework csc.exe
  (/platform:x86) when running on 64-bit Python with only a 32-bit DLL available.
- Exact FPModule_SDK.h V2.2.1 __stdcall C ABI: 512-byte template (684 Base64 chars),
  3-press enrollment callbacks, real-time 256x360 8-bit grayscale BMP preview, and
  true FPModule_GetQuality() score (0..100).
- ThreadingHTTPServer on http://127.0.0.1:18820 with CORS (/health, /status, /capture)
  plus embeddable start_bridge_in_background() / stop_bridge_server() for FastAPI.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import logging
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18820
DEFAULT_TIMEOUT = 20
DEFAULT_COLLECT_TIMES = 3

# ── FPModule_SDK.h V2.2.1 Constants ──────────────────────────────────────────
FP_SUCCESS = 0
FP_CONNECTION_ERR = 1
FP_TIMEOUT = 2
FP_ENROLL_FAIL = 3
FP_PARAM_ERR = 4
FP_EXTRACT_FAIL = 5
FP_MATCH_FAIL = 6

FP_FTP_MAX = 512
FP_IMAGE_WIDTH = 256
FP_IMAGE_HEIGHT = 360
FP_BMP_HEADER = 1078
TEMPLATE_BUF_SIZE = FP_FTP_MAX

FP_MSG_PRESS_FINGER = 0
FP_MSG_RISE_FINGER = 1
FP_MSG_ENROLL_TIME = 2
FP_MSG_CAPTURED_IMAGE = 3

PE_MACHINE_X86 = 0x014C
PE_MACHINE_X64 = 0x8664


class FP_IMAGE_DATA(ctypes.Structure):
    """Exact C struct layout matching FPModule_SDK.h on both x86 and x64."""

    _fields_ = [
        ("dwWidth", ctypes.c_int),
        ("dwHeight", ctypes.c_int),
        ("pbyImage", ctypes.c_void_p),
    ]


if hasattr(ctypes, "WINFUNCTYPE"):
    FP_MSG_CALLBACK_TYPE = ctypes.WINFUNCTYPE(None, ctypes.c_int, ctypes.c_void_p)
else:
    FP_MSG_CALLBACK_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_void_p)


_USB_HW_LOCK = threading.Lock()
_STATE_LOCK = threading.Lock()
_VERSION_CACHE_LOCK = threading.Lock()
_SDK_VERSION_CACHE: dict[tuple[str, int, int], str | None] = {}
_ACTIVE_CALLBACK_REF: Any = None
_ADDED_DLL_DIRS: set[str] = set()
_ADDED_DLL_DIR_HANDLES: list[Any] = []

_CAPTURE_STATE: dict[str, Any] = {
    "capturing": False,
    "step_text": "Sẵn sàng đầu đọc USB DS-K1F820-F",
    "enroll_step": 0,
    "collect_times": DEFAULT_COLLECT_TIMES,
    "image_data_url": None,
    "last_event": None,
    "last_quality": None,
    "last_error": None,
    "updated_at": None,
}


def _update_capture_state(**updates: Any) -> None:
    with _STATE_LOCK:
        _CAPTURE_STATE.update(updates)
        _CAPTURE_STATE["updated_at"] = time.time()


def get_capture_state_snapshot() -> dict[str, Any]:
    with _STATE_LOCK:
        return dict(_CAPTURE_STATE)


def get_python_arch() -> str:
    """Return current Python interpreter architecture: 'x64' or 'x86'."""
    return "x64" if struct.calcsize("P") == 8 else "x86"


def get_pe_arch(path: Path | str) -> str | None:
    """Inspect Windows PE header machine field (0x8664 -> 'x64', 0x014C -> 'x86')."""
    try:
        p = Path(path)
        if not p.is_file():
            return None
        with p.open("rb") as f:
            dos = f.read(0x40)
            if len(dos) < 0x40 or dos[:2] != b"MZ":
                return None
            pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
            f.seek(pe_offset)
            pe_hdr = f.read(6)
            if len(pe_hdr) < 6 or pe_hdr[:4] != b"PE\x00\x00":
                return None
            machine = struct.unpack_from("<H", pe_hdr, 4)[0]
            if machine == PE_MACHINE_X64:
                return "x64"
            if machine == PE_MACHINE_X86:
                return "x86"
            return None
    except OSError:
        return None


def _dll_filenames_for_arch(py_arch: str) -> list[str]:
    if py_arch == "x64":
        return ["FPModule_SDK_x64.dll", "FPModule_SDK.dll", "FPModule_SDK_x86.dll"]
    return ["FPModule_SDK_x86.dll", "FPModule_SDK.dll", "FPModule_SDK_x64.dll"]


def _collect_sdk_candidates(explicit_dir: str | None = None, py_arch: str | None = None) -> list[Path]:
    """Gather candidate SDK DLL paths in priority order (deduplicated)."""
    arch = py_arch or get_python_arch()
    names = _dll_filenames_for_arch(arch)
    raw_candidates: list[Path] = []

    if explicit_dir:
        exp = Path(explicit_dir)
        if exp.is_file():
            raw_candidates.append(exp)
        else:
            for name in names:
                raw_candidates.append(exp / name)
    else:
        env_path = (os.environ.get("HIK_FP_SDK_DLL") or "").strip()
        if env_path:
            ep = Path(env_path)
            if ep.is_file():
                raw_candidates.append(ep)
            elif ep.is_dir():
                for name in names:
                    raw_candidates.append(ep / name)

        repo_root = Path(__file__).resolve().parent.parent
        search_dirs = [
            repo_root / "drivers" / "dsk1f820f",
            Path.cwd() / "drivers" / "dsk1f820f",
            Path.cwd(),
        ]
        for directory in search_dirs:
            for name in names:
                raw_candidates.append(directory / name)

        # Shallow targeted check for existing iVMS-4200 installations on Windows
        if sys.platform == "win32":
            for base_str in (
                os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                os.environ.get("ProgramFiles", r"C:\Program Files"),
            ):
                base = Path(base_str)
                if not base.is_dir():
                    continue
                try:
                    for ivms_dir in base.glob("iVMS-4200*"):
                        if not ivms_dir.is_dir():
                            continue
                        for rel in (
                            "iVMS-4200 Client/Client",
                            "iVMS-4200 Client/Server",
                            "Client",
                            "",
                        ):
                            sub = ivms_dir / rel if rel else ivms_dir
                            if sub.is_dir():
                                for name in names:
                                    raw_candidates.append(sub / name)
                except OSError:
                    continue

    seen: set[str] = set()
    existing: list[Path] = []
    for p in raw_candidates:
        try:
            if not p.is_file():
                continue
            key = str(p.resolve()).lower()
        except OSError:
            continue
        if key not in seen:
            seen.add(key)
            existing.append(p)
    return existing


def resolve_sdk_dll(explicit_dir: str | None = None) -> dict[str, Any]:
    """Resolve the best SDK DLL matching current Python architecture, with x86 fallback info.

    Priority 1: Exact PE arch match (`get_pe_arch(p) == py_arch`).
    Priority 2: x86 DLL on x64 Python (uses csc.exe /platform:x86 cross-arch helper).
    """
    py_arch = get_python_arch()
    candidates = _collect_sdk_candidates(explicit_dir=explicit_dir, py_arch=py_arch)

    # Priority 1: Native architecture match (eliminates WinError 193 completely)
    for p in candidates:
        arch = get_pe_arch(p)
        if arch == py_arch:
            return {
                "path": p,
                "arch": arch,
                "py_arch": py_arch,
                "cross_arch_fallback": False,
            }

    # Priority 2: Cross-arch x86 fallback when Python is x64 and only 32-bit DLL exists
    if py_arch == "x64":
        for p in candidates:
            arch = get_pe_arch(p)
            if arch == "x86":
                return {
                    "path": p,
                    "arch": arch,
                    "py_arch": py_arch,
                    "cross_arch_fallback": True,
                }

    return {
        "path": None,
        "arch": None,
        "py_arch": py_arch,
        "cross_arch_fallback": False,
    }


def find_sdk_dll(explicit_dir: str | None = None) -> Path | None:
    """Locate the best FPModule_SDK DLL (native PE arch preferred, x86 fallback supported)."""
    return resolve_sdk_dll(explicit_dir=explicit_dir)["path"]


def raw_image_to_bmp_bytes(raw_pixels: bytes, width: int, height: int) -> bytes:
    """Convert raw 8-bit grayscale fingerprint pixels to a 1078-byte-header BMP (flipped vertically).

    Matches Hikvision FPutils.ImgBufferToBmpBuffer() from the official C# Demo.
    """
    if width <= 0 or height <= 0:
        raise ValueError("Invalid image dimensions")
    expected = width * height
    if len(raw_pixels) < expected:
        raw_pixels = raw_pixels + bytes(expected - len(raw_pixels))

    row_stride = (width + 3) & ~3
    pad_len = row_stride - width
    pad_bytes = b"\x00" * pad_len
    image_size = row_stride * height
    file_size = FP_BMP_HEADER + image_size

    file_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, FP_BMP_HEADER)
    info_header = struct.pack(
        "<IIIHHIIIIII",
        40,          # biSize
        width,       # biWidth
        height,      # biHeight (positive = bottom-up)
        1,           # biPlanes
        8,           # biBitCount (8-bit grayscale)
        0,           # biCompression (BI_RGB)
        image_size,  # biSizeImage
        0,           # biXPelsPerMeter
        0,           # biYPelsPerMeter
        256,         # biClrUsed
        0,           # biClrImportant
    )
    palette = b"".join(bytes((i, i, i, 0)) for i in range(256))

    rows = [
        raw_pixels[y * width : (y + 1) * width] + pad_bytes
        for y in range(height - 1, -1, -1)
    ]
    return file_header + info_header + palette + b"".join(rows)


def raw_image_to_bmp_data_url(raw_pixels: bytes, width: int, height: int) -> str:
    """Encode raw 8-bit grayscale fingerprint pixels as a data:image/bmp;base64,... URL."""
    bmp_bytes = raw_image_to_bmp_bytes(raw_pixels, width, height)
    return "data:image/bmp;base64," + base64.b64encode(bmp_bytes).decode("ascii")


def _sdk_error_message(code: int) -> str:
    if code == FP_CONNECTION_ERR:
        return (
            "Không kết nối được đầu đọc USB DS-K1F820-F. "
            "Hãy kiểm tra cáp USB đã cắm chắc vào máy chưa."
        )
    if code == FP_TIMEOUT:
        return (
            "Hết thời gian chờ đặt ngón tay lên đầu đọc USB DS-K1F820-F. "
            "Vui lòng bấm Start và đặt ngón tay lại."
        )
    if code == FP_ENROLL_FAIL:
        return (
            "Đăng ký vân tay chưa khớp qua các lần nhấn. "
            "Hãy dùng cùng 1 ngón tay đặt phẳng, rõ nét lên mắt đọc và thử lại."
        )
    if code == FP_PARAM_ERR:
        return "Lỗi tham số SDK (mã 4)."
    if code == FP_EXTRACT_FAIL:
        return (
            "Không trích xuất được đặc trưng vân tay (vân tay quá mờ/ướt). "
            "Vui lòng lau sạch mắt đọc và thử lại."
        )
    return f"Thu vân tay USB không thành công (mã lỗi SDK={code})."


def _load_native_sdk(dll_path: Path) -> Any:
    """Load FPModule_SDK DLL using ctypes.WinDLL with safe DLL directory registration."""
    dll_dir = str(dll_path.resolve().parent)
    if hasattr(os, "add_dll_directory") and dll_dir not in _ADDED_DLL_DIRS:
        try:
            handle = os.add_dll_directory(dll_dir)
            _ADDED_DLL_DIRS.add(dll_dir)
            _ADDED_DLL_DIR_HANDLES.append(handle)
        except OSError:
            pass
    if hasattr(ctypes, "WinDLL"):
        return ctypes.WinDLL(str(dll_path))
    return ctypes.CDLL(str(dll_path))


def _configure_sdk_signatures(sdk: Any) -> None:
    """Bind exact FPModule_SDK.h V2.2.1 argtypes/restype when backed by real ctypes functions."""
    specs = {
        "FPModule_OpenDevice": ([], ctypes.c_int),
        "FPModule_CloseDevice": ([], ctypes.c_int),
        "FPModule_SetTimeout": ([ctypes.c_int], ctypes.c_int),
        "FPModule_SetCollectTimes": ([ctypes.c_int], ctypes.c_int),
        "FPModule_InstallMessageHandler": ([FP_MSG_CALLBACK_TYPE], ctypes.c_int),
        "FPModule_FpEnroll": ([ctypes.c_void_p], ctypes.c_int),
        "FPModule_GetQuality": ([ctypes.c_void_p], ctypes.c_int),
        "FPModule_GetSDKVersion": ([ctypes.c_void_p], ctypes.c_int),
        "FPModule_GetDeviceInfo": ([ctypes.c_void_p], ctypes.c_int),
    }
    for fn_name, (argtypes, restype) in specs.items():
        fn = getattr(sdk, fn_name, None)
        if fn is not None and isinstance(fn, ctypes._CFuncPtr):
            fn.argtypes = argtypes
            fn.restype = restype


# ── Cross-Arch x86 Helper (compiled via .NET Framework csc.exe /platform:x86) ──

_X86_HELPER_CS = r"""
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace HikFpX86Helper
{
    [StructLayout(LayoutKind.Sequential)]
    struct FP_IMAGE_DATA
    {
        public int dwWidth;
        public int dwHeight;
        public IntPtr pbyImage;
    }

    class Program
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool SetDllDirectory(string lpPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr LoadLibrary(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate void FpMessageHandler(int enMsgType, IntPtr pMsgData);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate int FnVoid();

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate int FnInt(int val);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate int FnBuf(byte[] buf);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate int FnInstall(FpMessageHandler cb);

        static FpMessageHandler _cbRef;

        static T GetFn<T>(IntPtr mod, string name) where T : class
        {
            IntPtr p = GetProcAddress(mod, name);
            if (p == IntPtr.Zero) return null;
            return Marshal.GetDelegateForFunctionPointer(p, typeof(T)) as T;
        }

        static string JsonEsc(string s)
        {
            if (s == null) return "";
            var sb = new StringBuilder();
            foreach (char c in s)
            {
                if (c == '\\') sb.Append("\\\\");
                else if (c == '"') sb.Append("\\\"");
                else if (c == '\r') sb.Append("\\r");
                else if (c == '\n') sb.Append("\\n");
                else if (c == '\t') sb.Append("\\t");
                else if (c < 32) sb.AppendFormat("\\u{0:x4}", (int)c);
                else sb.Append(c);
            }
            return sb.ToString();
        }

        static byte[] RawToBmp(byte[] src, int w, int h)
        {
            int stride = (w + 3) & ~3;
            int imgSize = stride * h;
            int fileSize = 1078 + imgSize;
            byte[] bmp = new byte[fileSize];
            bmp[0] = 0x42; bmp[1] = 0x4D;
            BitConverter.GetBytes(fileSize).CopyTo(bmp, 2);
            BitConverter.GetBytes(1078).CopyTo(bmp, 10);
            BitConverter.GetBytes(40).CopyTo(bmp, 14);
            BitConverter.GetBytes(w).CopyTo(bmp, 18);
            BitConverter.GetBytes(h).CopyTo(bmp, 22);
            bmp[26] = 1; bmp[28] = 8;
            BitConverter.GetBytes(imgSize).CopyTo(bmp, 34);
            BitConverter.GetBytes(256).CopyTo(bmp, 46);
            for (int i = 0; i < 256; i++)
            {
                int o = 54 + i * 4;
                bmp[o] = (byte)i; bmp[o + 1] = (byte)i; bmp[o + 2] = (byte)i; bmp[o + 3] = 0;
            }
            for (int y = 0; y < h; y++)
            {
                Buffer.BlockCopy(src, y * w, bmp, 1078 + (h - 1 - y) * stride, w);
            }
            return bmp;
        }

        static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            if (args.Length < 2)
            {
                Console.WriteLine("{\"event\":\"result\",\"ok\":false,\"message\":\"Missing args\"}");
                return 1;
            }
            string cmd = args[0];
            string dllPath = args[1];
            string dir = Path.GetDirectoryName(dllPath);
            if (!string.IsNullOrEmpty(dir)) SetDllDirectory(dir);
            IntPtr mod = LoadLibrary(dllPath);
            if (mod == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                Console.WriteLine("{\"event\":\"result\",\"ok\":false,\"message\":\"LoadLibrary failed: Win32Error " + err + "\"}");
                return 2;
            }

            if (cmd == "version")
            {
                var getVer = GetFn<FnBuf>(mod, "FPModule_GetSDKVersion");
                if (getVer == null)
                {
                    Console.WriteLine("{\"ok\":false,\"sdk_version\":null}");
                    return 0;
                }
                byte[] buf = new byte[64];
                int ret = getVer(buf);
                int len = Array.IndexOf(buf, (byte)0);
                if (len < 0) len = buf.Length;
                string ver = Encoding.ASCII.GetString(buf, 0, len).Trim();
                Console.WriteLine("{\"ok\":" + (ret == 0 ? "true" : "false") + ",\"sdk_version\":\"" + JsonEsc(ver) + "\"}");
                return 0;
            }

            if (cmd == "enroll")
            {
                int timeoutSec = args.Length >= 3 ? int.Parse(args[2]) : 20;
                int collectTimes = args.Length >= 4 ? int.Parse(args[3]) : 3;
                var openFn = GetFn<FnVoid>(mod, "FPModule_OpenDevice");
                var closeFn = GetFn<FnVoid>(mod, "FPModule_CloseDevice");
                var setTimeout = GetFn<FnInt>(mod, "FPModule_SetTimeout");
                var setTimes = GetFn<FnInt>(mod, "FPModule_SetCollectTimes");
                var installCb = GetFn<FnInstall>(mod, "FPModule_InstallMessageHandler");
                var enrollFn = GetFn<FnBuf>(mod, "FPModule_FpEnroll");
                var qualityFn = GetFn<FnBuf>(mod, "FPModule_GetQuality");

                if (openFn == null || enrollFn == null)
                {
                    Console.WriteLine("{\"event\":\"result\",\"ok\":false,\"message\":\"Missing SDK functions\"}");
                    return 3;
                }

                bool opened = false;
                try
                {
                    int rOpen = openFn();
                    if (rOpen != 0)
                    {
                        Console.WriteLine("{\"event\":\"result\",\"ok\":false,\"error_code\":" + rOpen + "}");
                        return 0;
                    }
                    opened = true;
                    if (setTimeout != null) setTimeout(timeoutSec);
                    if (setTimes != null) setTimes(collectTimes);
                    if (installCb != null)
                    {
                        _cbRef = delegate(int msgType, IntPtr msgData)
                        {
                            try
                            {
                                if (msgType == 0)
                                {
                                    Console.WriteLine("{\"event\":\"press\"}");
                                    Console.Out.Flush();
                                }
                                else if (msgType == 1)
                                {
                                    Console.WriteLine("{\"event\":\"rise\"}");
                                    Console.Out.Flush();
                                }
                                else if (msgType == 2 && msgData != IntPtr.Zero)
                                {
                                    int step = Marshal.ReadInt32(msgData);
                                    Console.WriteLine("{\"event\":\"step\",\"step\":" + step + "}");
                                    Console.Out.Flush();
                                }
                                else if (msgType == 3 && msgData != IntPtr.Zero)
                                {
                                    FP_IMAGE_DATA img = (FP_IMAGE_DATA)Marshal.PtrToStructure(msgData, typeof(FP_IMAGE_DATA));
                                    if (img.dwWidth > 0 && img.dwWidth <= 1024 && img.dwHeight > 0 && img.dwHeight <= 1024 && img.pbyImage != IntPtr.Zero)
                                    {
                                        byte[] raw = new byte[img.dwWidth * img.dwHeight];
                                        Marshal.Copy(img.pbyImage, raw, 0, raw.Length);
                                        byte[] bmp = RawToBmp(raw, img.dwWidth, img.dwHeight);
                                        string b64 = Convert.ToBase64String(bmp);
                                        Console.WriteLine("{\"event\":\"image\",\"image_data_url\":\"data:image/bmp;base64," + b64 + "\"}");
                                        Console.Out.Flush();
                                    }
                                }
                            }
                            catch { }
                        };
                        installCb(_cbRef);
                    }

                    byte[] tpl = new byte[512];
                    int ret = enrollFn(tpl);
                    if (ret != 0)
                    {
                        Console.WriteLine("{\"event\":\"result\",\"ok\":false,\"error_code\":" + ret + "}");
                        return 0;
                    }
                    int quality = qualityFn != null ? qualityFn(tpl) : 90;
                    if (quality < 0) quality = 0;
                    if (quality > 100) quality = 100;
                    string tplB64 = Convert.ToBase64String(tpl, 0, 512);
                    Console.WriteLine("{\"event\":\"result\",\"ok\":true,\"template_data\":\"" + tplB64 + "\",\"quality\":" + quality + "}");
                    return 0;
                }
                finally
                {
                    if (opened && closeFn != null)
                    {
                        try { closeFn(); } catch { }
                    }
                    GC.KeepAlive(_cbRef);
                }
            }
            return 1;
        }
    }
}
"""


def find_csc_exe() -> Path | None:
    """Locate .NET Framework csc.exe capable of compiling /platform:x86 helpers."""
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    candidates = [
        windir / "Microsoft.NET" / "Framework" / "v4.0.30319" / "csc.exe",
        windir / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe",
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def ensure_x86_helper_exe(cache_dir: Path | None = None) -> Path:
    """Compile (and cache) the lightweight /platform:x86 helper executable using csc.exe."""
    csc = find_csc_exe()
    if csc is None:
        raise RuntimeError(
            "Không tìm thấy .NET Framework csc.exe để chạy cầu nối dự phòng cho DLL 32-bit."
        )
    repo_root = Path(__file__).resolve().parent.parent
    target_dir = cache_dir or (repo_root / "drivers" / "dsk1f820f" / ".bin")
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        target_dir = repo_root / "logs" / "tmp"
        target_dir.mkdir(parents=True, exist_ok=True)

    src_hash = hashlib.sha256(_X86_HELPER_CS.encode("utf-8")).hexdigest()[:12]
    exe_path = target_dir / f"dsk1f820_x86_helper_{src_hash}.exe"
    if exe_path.is_file() and exe_path.stat().st_size > 0:
        return exe_path

    cs_path = target_dir / f"dsk1f820_x86_helper_{src_hash}.cs"
    cs_path.write_text(_X86_HELPER_CS, encoding="utf-8")
    proc = subprocess.run(
        [
            str(csc),
            "/nologo",
            "/target:exe",
            "/platform:x86",
            "/optimize+",
            f"/out:{exe_path}",
            str(cs_path),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0 or not exe_path.is_file():
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"Biên dịch x86 helper thất bại: {err}")
    return exe_path


def get_sdk_version(dll_path: Path | None = None, *, cross_arch_fallback: bool = False) -> str | None:
    """Query FPModule_GetSDKVersion() from the DLL (cached by path/mtime/size)."""
    if dll_path is None or not dll_path.is_file():
        return None
    try:
        st = dll_path.stat()
        cache_key = (str(dll_path.resolve()).lower(), st.st_mtime_ns, st.st_size)
    except OSError:
        return None

    with _VERSION_CACHE_LOCK:
        if cache_key in _SDK_VERSION_CACHE:
            return _SDK_VERSION_CACHE[cache_key]

    version_str: str | None = None
    try:
        if cross_arch_fallback:
            exe = ensure_x86_helper_exe()
            proc = subprocess.run(
                [str(exe), "version", str(dll_path)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout.strip().splitlines()[-1])
                version_str = (data.get("sdk_version") or "").strip() or None
        else:
            sdk = _load_native_sdk(dll_path)
            _configure_sdk_signatures(sdk)
            ver_fn = getattr(sdk, "FPModule_GetSDKVersion", None)
            if ver_fn is not None:
                buf = ctypes.create_string_buffer(64)
                if int(ver_fn(buf)) == FP_SUCCESS:
                    version_str = buf.value.decode("ascii", errors="replace").strip() or None
    except Exception as exc:
        logger.debug("Could not read FPModule_GetSDKVersion from %s: %s", dll_path, exc)
        version_str = None

    with _VERSION_CACHE_LOCK:
        _SDK_VERSION_CACHE[cache_key] = version_str
    return version_str


def get_usb_status(explicit_dir: str | None = None) -> dict[str, Any]:
    """Return combined SDK availability metadata + live enrollment status/preview."""
    info = resolve_sdk_dll(explicit_dir=explicit_dir)
    dll_path: Path | None = info["path"]
    cross_arch: bool = bool(info["cross_arch_fallback"])
    sdk_version = (
        get_sdk_version(dll_path, cross_arch_fallback=cross_arch)
        if dll_path is not None
        else None
    )
    state = get_capture_state_snapshot()
    return {
        "ok": True,
        "device": "DS_K1F820_F",
        "sdk_available": dll_path is not None,
        "sdk_arch": info["arch"],
        "python_arch": info["py_arch"],
        "cross_arch_fallback": cross_arch,
        "sdk_version": sdk_version,
        "sdk_path": str(dll_path) if dll_path else None,
        "capturing": bool(state["capturing"]),
        "step_text": state["step_text"],
        "enroll_step": int(state["enroll_step"] or 0),
        "collect_times": int(state["collect_times"] or DEFAULT_COLLECT_TIMES),
        "image_data_url": state["image_data_url"],
        "last_event": state["last_event"],
        "last_quality": state["last_quality"],
        "last_error": state["last_error"],
    }


def _capture_via_x86_helper(
    dll_path: Path,
    timeout: int,
    collect_times: int,
    sdk_version: str | None,
) -> dict[str, Any]:
    """Execute 32-bit FPModule_SDK.dll inside the compiled /platform:x86 subprocess."""
    try:
        exe = ensure_x86_helper_exe()
    except Exception as exc:
        return {
            "ok": False,
            "sdk_available": False,
            "sdk_arch": "x86",
            "sdk_version": sdk_version,
            "sdk_path": str(dll_path),
            "cross_arch_fallback": True,
            "message": str(exc),
        }

    _update_capture_state(
        capturing=True,
        enroll_step=0,
        collect_times=collect_times,
        image_data_url=None,
        last_event="start",
        last_error=None,
        step_text=f"Đặt ngón tay lên cảm biến USB (0/{collect_times})...",
    )
    latest_image: str | None = None
    final_result: dict[str, Any] | None = None

    proc = subprocess.Popen(
        [str(exe), "enroll", str(dll_path), str(timeout), str(collect_times)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    max_wait = max(30, timeout * max(collect_times, 1) + 15)
    deadline = time.monotonic() + max_wait

    try:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            if time.monotonic() > deadline:
                proc.kill()
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue
            etype = evt.get("event")
            if etype == "press":
                _update_capture_state(
                    step_text="Đặt ngón tay lên cảm biến USB...",
                    last_event="press_finger",
                )
            elif etype == "rise":
                _update_capture_state(
                    step_text="Nhấc ngón tay lên rồi đặt lại...",
                    last_event="rise_finger",
                )
            elif etype == "step":
                step = int(evt.get("step") or 0)
                _update_capture_state(
                    enroll_step=step,
                    step_text=f"Đang thu mẫu lần {step}/{collect_times} — giữ yên ngón tay...",
                    last_event="enroll_time",
                )
            elif etype == "image":
                latest_image = evt.get("image_data_url")
                _update_capture_state(
                    image_data_url=latest_image,
                    last_event="captured_image",
                )
            elif etype == "result":
                final_result = evt
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        return {
            "ok": False,
            "sdk_available": True,
            "sdk_arch": "x86",
            "sdk_version": sdk_version,
            "sdk_path": str(dll_path),
            "cross_arch_fallback": True,
            "error_code": FP_TIMEOUT,
            "image_data_url": latest_image,
            "message": _sdk_error_message(FP_TIMEOUT),
        }
    finally:
        _update_capture_state(capturing=False)

    if not final_result:
        err_out = (proc.stderr.read() if proc.stderr else "").strip()
        msg = err_out or "Tiến trình cầu nối x86 kết thúc không trả kết quả."
        return {
            "ok": False,
            "sdk_available": True,
            "sdk_arch": "x86",
            "sdk_version": sdk_version,
            "sdk_path": str(dll_path),
            "cross_arch_fallback": True,
            "image_data_url": latest_image,
            "message": msg,
        }

    if not final_result.get("ok"):
        err_code = final_result.get("error_code")
        msg = final_result.get("message") or (
            _sdk_error_message(int(err_code)) if err_code is not None else "Thu vân tay USB không thành công."
        )
        _update_capture_state(last_error=msg, step_text=msg)
        return {
            "ok": False,
            "sdk_available": True,
            "sdk_arch": "x86",
            "sdk_version": sdk_version,
            "sdk_path": str(dll_path),
            "cross_arch_fallback": True,
            "error_code": err_code,
            "image_data_url": latest_image,
            "message": msg,
        }

    quality = int(final_result.get("quality") or 90)
    ok_msg = f"Thu vân tay thành công từ DS-K1F820-F (Chất lượng {quality}/100)"
    _update_capture_state(
        enroll_step=collect_times,
        last_quality=quality,
        last_error=None,
        step_text=ok_msg,
    )
    return {
        "ok": True,
        "sdk_available": True,
        "sdk_arch": "x86",
        "sdk_version": sdk_version,
        "sdk_path": str(dll_path),
        "cross_arch_fallback": True,
        "template_data": final_result["template_data"],
        "template_bytes": FP_FTP_MAX,
        "quality": quality,
        "collect_times": collect_times,
        "image_data_url": latest_image,
        "source_device": "DS_K1F820_F (USB)",
        "message": ok_msg,
    }


def _enroll_with_sdk_object(
    sdk: Any,
    dll_path: Path | None,
    sdk_arch: str | None,
    sdk_version: str | None,
    timeout: int,
    collect_times: int,
) -> dict[str, Any]:
    """Run FPModule_SDK V2.2.1 enrollment flow against a loaded WinDLL or mock SDK object."""
    global _ACTIVE_CALLBACK_REF

    _configure_sdk_signatures(sdk)
    open_fn = getattr(sdk, "FPModule_OpenDevice", None)
    close_fn = getattr(sdk, "FPModule_CloseDevice", None)
    set_timeout_fn = getattr(sdk, "FPModule_SetTimeout", None)
    set_collect_fn = getattr(sdk, "FPModule_SetCollectTimes", None)
    install_cb_fn = getattr(sdk, "FPModule_InstallMessageHandler", None)
    enroll_fn = getattr(sdk, "FPModule_FpEnroll", None)
    quality_fn = getattr(sdk, "FPModule_GetQuality", None)

    if open_fn is None or enroll_fn is None:
        return {
            "ok": False,
            "sdk_available": True,
            "sdk_arch": sdk_arch,
            "sdk_version": sdk_version,
            "sdk_path": str(dll_path) if dll_path else None,
            "message": "FPModule_SDK.dll thiếu hàm FPModule_OpenDevice hoặc FPModule_FpEnroll.",
        }

    _update_capture_state(
        capturing=True,
        enroll_step=0,
        collect_times=collect_times,
        image_data_url=None,
        last_event="opening",
        last_error=None,
        step_text="Đang mở kết nối đầu đọc USB DS-K1F820-F...",
    )

    latest_image: dict[str, str | None] = {"url": None}

    def _on_sdk_message(msg_type: int, msg_data: int | None) -> None:
        try:
            mtype = int(msg_type)
            if mtype == FP_MSG_PRESS_FINGER:
                _update_capture_state(
                    step_text="Đặt ngón tay lên cảm biến USB...",
                    last_event="press_finger",
                )
            elif mtype == FP_MSG_RISE_FINGER:
                _update_capture_state(
                    step_text="Nhấc ngón tay lên rồi đặt lại...",
                    last_event="rise_finger",
                )
            elif mtype == FP_MSG_ENROLL_TIME:
                step = 0
                if msg_data:
                    step = int(ctypes.c_int.from_address(int(msg_data)).value)
                _update_capture_state(
                    enroll_step=step,
                    step_text=f"Đang thu mẫu lần {step}/{collect_times} — giữ yên ngón tay...",
                    last_event="enroll_time",
                )
            elif mtype == FP_MSG_CAPTURED_IMAGE and msg_data:
                img_struct = FP_IMAGE_DATA.from_address(int(msg_data))
                w = int(img_struct.dwWidth)
                h = int(img_struct.dwHeight)
                ptr = img_struct.pbyImage
                if 0 < w <= 1024 and 0 < h <= 1024 and ptr:
                    raw = ctypes.string_at(ptr, w * h)
                    url = raw_image_to_bmp_data_url(raw, w, h)
                    latest_image["url"] = url
                    _update_capture_state(
                        image_data_url=url,
                        last_event="captured_image",
                    )
        except Exception as exc:
            logger.debug("Ignored error in FPModule message callback: %s", exc)

    # Keep callback reference alive across entire native call to prevent GC crash
    cb_ref = FP_MSG_CALLBACK_TYPE(_on_sdk_message)
    _ACTIVE_CALLBACK_REF = cb_ref

    opened = False
    try:
        ret_open = int(open_fn())
        if ret_open != FP_SUCCESS:
            msg = _sdk_error_message(ret_open)
            _update_capture_state(last_error=msg, step_text=msg)
            return {
                "ok": False,
                "sdk_available": True,
                "sdk_arch": sdk_arch,
                "sdk_version": sdk_version,
                "sdk_path": str(dll_path) if dll_path else None,
                "error_code": ret_open,
                "message": msg,
            }
        opened = True

        if set_timeout_fn is not None:
            set_timeout_fn(int(timeout))
        if set_collect_fn is not None:
            set_collect_fn(int(collect_times))
        if install_cb_fn is not None:
            install_cb_fn(cb_ref)

        _update_capture_state(
            step_text=f"Đặt ngón tay lên cảm biến USB (0/{collect_times})...",
            last_event="ready",
        )

        # Exact 512-byte zeroed template buffer per FPModule_SDK.h (FP_FTP_MAX = 512)
        tpl_buf = ctypes.create_string_buffer(FP_FTP_MAX)
        ret = int(enroll_fn(tpl_buf))
        if ret != FP_SUCCESS:
            msg = _sdk_error_message(ret)
            _update_capture_state(last_error=msg, step_text=msg)
            return {
                "ok": False,
                "sdk_available": True,
                "sdk_arch": sdk_arch,
                "sdk_version": sdk_version,
                "sdk_path": str(dll_path) if dll_path else None,
                "error_code": ret,
                "image_data_url": latest_image["url"],
                "message": msg,
            }

        raw_bytes = tpl_buf.raw[:FP_FTP_MAX]
        quality = 90
        if quality_fn is not None:
            try:
                quality = max(0, min(100, int(quality_fn(tpl_buf))))
            except Exception:
                quality = 90

        template_b64 = base64.b64encode(raw_bytes).decode("ascii")
        ok_msg = f"Thu vân tay thành công từ DS-K1F820-F (Chất lượng {quality}/100)"
        _update_capture_state(
            enroll_step=collect_times,
            last_quality=quality,
            last_error=None,
            step_text=ok_msg,
        )
        return {
            "ok": True,
            "sdk_available": True,
            "sdk_arch": sdk_arch,
            "sdk_version": sdk_version,
            "sdk_path": str(dll_path) if dll_path else None,
            "template_data": template_b64,
            "template_bytes": FP_FTP_MAX,
            "quality": quality,
            "collect_times": collect_times,
            "image_data_url": latest_image["url"],
            "source_device": "DS_K1F820_F (USB)",
            "message": ok_msg,
        }
    except Exception as exc:
        msg = f"Lỗi khi thu vân tay USB DS-K1F820-F: {exc}"
        _update_capture_state(last_error=msg, step_text=msg)
        return {
            "ok": False,
            "sdk_available": True,
            "sdk_arch": sdk_arch,
            "sdk_version": sdk_version,
            "sdk_path": str(dll_path) if dll_path else None,
            "image_data_url": latest_image["url"],
            "message": msg,
        }
    finally:
        if opened and close_fn is not None:
            try:
                close_fn()
            except Exception:
                pass
        _ACTIVE_CALLBACK_REF = None
        _update_capture_state(capturing=False)


def capture_local_usb_fingerprint(
    explicit_dir: str | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    collect_times: int = DEFAULT_COLLECT_TIMES,
) -> dict[str, Any]:
    """Capture a 512-byte fingerprint template from USB DS-K1F820-F via FPModule_SDK V2.2.1.

    Thread-safe: serializes USB hardware access via _USB_HW_LOCK and always closes
    the device handle in `finally`.
    """
    clamped_timeout = max(1, min(60, int(timeout or DEFAULT_TIMEOUT)))
    clamped_times = max(0, min(4, int(DEFAULT_COLLECT_TIMES if collect_times is None else collect_times)))

    info = resolve_sdk_dll(explicit_dir=explicit_dir)
    dll_path: Path | None = info["path"]
    sdk_arch: str | None = info["arch"]
    cross_arch: bool = bool(info["cross_arch_fallback"])

    if dll_path is None:
        return {
            "ok": False,
            "sdk_available": False,
            "sdk_arch": None,
            "sdk_version": None,
            "sdk_path": None,
            "message": (
                "Chưa tìm thấy FPModule_SDK_x64.dll / FPModule_SDK.dll của đầu đọc USB DS-K1F820-F "
                "(đặt file DLL vào thư mục drivers/dsk1f820f/ "
                "hoặc chọn chế độ Card Reader qua thiết bị chấm công/kiểm soát cửa hỗ trợ vân tay)."
            ),
        }

    if not _USB_HW_LOCK.acquire(blocking=False):
        return {
            "ok": False,
            "sdk_available": True,
            "sdk_arch": sdk_arch,
            "sdk_path": str(dll_path),
            "message": "Đầu đọc USB DS-K1F820-F đang bận thu mẫu vân tay khác. Vui lòng đợi hoàn tất.",
        }

    try:
        sdk_version = get_sdk_version(dll_path, cross_arch_fallback=cross_arch)
        if cross_arch:
            return _capture_via_x86_helper(dll_path, clamped_timeout, clamped_times, sdk_version)

        try:
            sdk = _load_native_sdk(dll_path)
        except OSError as exc:
            return {
                "ok": False,
                "sdk_available": False,
                "sdk_arch": sdk_arch,
                "sdk_version": sdk_version,
                "sdk_path": str(dll_path),
                "message": (
                    f"Không nạp được {dll_path.name}: {exc}. "
                    "Kiểm tra kiến trúc 32-bit/64-bit của Python khớp với FPModule_SDK."
                ),
            }

        return _enroll_with_sdk_object(
            sdk=sdk,
            dll_path=dll_path,
            sdk_arch=sdk_arch,
            sdk_version=sdk_version,
            timeout=clamped_timeout,
            collect_times=clamped_times,
        )
    finally:
        _update_capture_state(capturing=False)
        _USB_HW_LOCK.release()


# ── Threaded Local HTTP Bridge (127.0.0.1:18820) ─────────────────────────────

class _BridgeHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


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
        route = self.path.split("?")[0]
        if route in ("/", "/health"):
            st = get_usb_status()
            self._send_json(200, {
                "ok": True,
                "device": st["device"],
                "sdk_available": st["sdk_available"],
                "sdk_arch": st["sdk_arch"],
                "python_arch": st["python_arch"],
                "cross_arch_fallback": st["cross_arch_fallback"],
                "sdk_version": st["sdk_version"],
                "sdk_path": st["sdk_path"],
                "capturing": st["capturing"],
                "step_text": st["step_text"],
                "enroll_step": st["enroll_step"],
                "collect_times": st["collect_times"],
            })
            return
        if route == "/status":
            self._send_json(200, get_usb_status())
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
        timeout = int(body.get("timeout") or DEFAULT_TIMEOUT)
        collect_times = int(
            DEFAULT_COLLECT_TIMES
            if body.get("collect_times") is None
            else body.get("collect_times")
        )
        result = capture_local_usb_fingerprint(timeout=timeout, collect_times=collect_times)
        self._send_json(200 if result.get("ok") else 400, result)

    def log_message(self, fmt: str, *args: Any) -> None:
        if __name__ == "__main__":
            sys.stdout.write(f"[DS-K1F820-F Bridge] {self.address_string()} - {fmt % args}\n")
            sys.stdout.flush()
        else:
            logger.debug("[DS-K1F820-F Bridge] %s - %s", self.address_string(), fmt % args)


def is_bridge_port_listening(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> bool:
    """Return True if a TCP listener is already bound on host:port."""
    try:
        with socket.create_connection((host, int(port)), timeout=0.25):
            return True
    except OSError:
        return False


def start_bridge_in_background(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> tuple[ThreadingHTTPServer, threading.Thread] | None:
    """Start the DS-K1F820-F ThreadingHTTPServer in a daemon thread if port is free."""
    port_int = int(port or DEFAULT_PORT)
    if is_bridge_port_listening(host, port_int):
        logger.info(
            "DS-K1F820-F USB bridge port %s:%d is already in use; reusing existing listener",
            host, port_int,
        )
        return None
    try:
        server = _BridgeHTTPServer((host, port_int), _BridgeHandler)
    except OSError as exc:
        logger.warning("Could not bind DS-K1F820-F USB bridge on %s:%d: %s", host, port_int, exc)
        return None

    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.5},
        name="dsk1f820-usb-bridge",
        daemon=True,
    )
    thread.start()
    status = get_usb_status()
    logger.info(
        "DS-K1F820-F USB bridge listening on http://%s:%d (sdk_available=%s, arch=%s, version=%s)",
        host, port_int, status["sdk_available"], status["sdk_arch"], status["sdk_version"],
    )
    return server, thread


def stop_bridge_server(handle: tuple[ThreadingHTTPServer, threading.Thread] | None) -> None:
    """Gracefully shut down a background bridge server started by start_bridge_in_background()."""
    if handle is None:
        return
    server, thread = handle
    try:
        server.shutdown()
    except Exception:
        pass
    try:
        server.server_close()
    except Exception:
        pass
    try:
        thread.join(timeout=2.0)
    except Exception:
        pass


def main() -> None:
    host = os.environ.get("HIK_FP_BRIDGE_HOST", DEFAULT_HOST)
    port = int(os.environ.get("HIK_FP_BRIDGE_PORT", str(DEFAULT_PORT)))
    status = get_usb_status()
    print(f"Hikvision DS-K1F820-F Local Bridge listening on http://{host}:{port}")
    if status["sdk_available"]:
        print(
            f"SDK: {status['sdk_path']} "
            f"(arch={status['sdk_arch']}, python={status['python_arch']}, "
            f"version={status['sdk_version'] or 'unknown'}, "
            f"x86_fallback={status['cross_arch_fallback']})"
        )
    else:
        print("FPModule_SDK: NOT FOUND (put FPModule_SDK_x64.dll into drivers/dsk1f820f/)")
    server = _BridgeHTTPServer((host, port), _BridgeHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBridge stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

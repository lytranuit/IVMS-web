import asyncio
import base64
import hashlib
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import async_session_factory
from app.core.datetime_utils import to_local
from app.core.security import decrypt_secret, encrypt_secret
from app.models.access_event import AccessEvent
from app.models.device import Device
from app.models.person import Person, PersonCard
from app.models.person_folder import PersonFolder
from app.models.third_party_db import ThirdPartyDbConfig

logger = logging.getLogger("hik-access")

IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

ODBC_DRIVER_PRIORITY = [
    "ODBC Driver 18 for SQL Server",
    "ODBC Driver 17 for SQL Server",
    "ODBC Driver 13 for SQL Server",
    "SQL Server Native Client 11.0",
    "SQL Server",
]

ODBC_DRIVER_MANAGER_SQLSTATES = {
    "IM001", "IM002", "IM003", "IM004", "IM005", "IM006", "IM009",
}

# Exact 9 standard iVMS-4200 "Apply to Database" columns
FIELD_SPECS: list[dict[str, Any]] = [
    {"key": "employee_no", "ivms_label": "ID", "label": "Mã nhân viên (ID)", "sql_type": "VARCHAR(50) NOT NULL", "example": "ID", "primary": True, "format_kind": "identity_note"},
    {"key": "event_datetime", "ivms_label": "Authentication Date and Time", "label": "Ngày giờ xác thực", "sql_type": "DATETIME NOT NULL", "example": "datetime", "primary": True, "format_kind": "datetime"},
    {"key": "event_date", "ivms_label": "Authentication Date", "label": "Ngày xác thực", "sql_type": "DATE NULL", "example": "date", "primary": True, "format_kind": "date"},
    {"key": "event_time", "ivms_label": "Authentication Time", "label": "Giờ xác thực", "sql_type": "TIME(0) NULL", "example": "time", "primary": True, "format_kind": "time"},
    {"key": "direction", "ivms_label": "Direction", "label": "Chiều ra/vào", "sql_type": "VARCHAR(50) NULL", "example": "status", "primary": True, "format_kind": "direction"},
    {"key": "device_name", "ivms_label": "Device Name", "label": "Tên thiết bị", "sql_type": "VARCHAR(255) NOT NULL", "example": "device", "primary": True, "format_kind": "none"},
    {"key": "device_serial", "ivms_label": "Device Serial No.", "label": "Serial thiết bị", "sql_type": "VARCHAR(255) NULL", "example": "deviceno", "primary": True, "format_kind": "none"},
    {"key": "person_name", "ivms_label": "Person Name", "label": "Họ tên", "sql_type": "VARCHAR(255) NULL", "example": "person_name", "primary": True, "format_kind": "none"},
    {"key": "card_no", "ivms_label": "Card No.", "label": "Số thẻ", "sql_type": "VARCHAR(255) NULL", "example": "card", "primary": True, "format_kind": "none"},
]
FIELD_SPEC_MAP = {f["key"]: f for f in FIELD_SPECS}
STRING_EMPTY_FALLBACK_KEYS = {"direction", "device_name", "device_serial", "person_name", "card_no"}
BATCH_COMMIT_SIZE = 50

DATETIME_FORMATS: dict[str, str] = {
    "yyyy-MM-ddTHH:mm:ss": "%Y-%m-%dT%H:%M:%S",
    "yyyy-MM-dd HH:mm:ss": "%Y-%m-%d %H:%M:%S",
}
DATE_FORMATS: dict[str, str] = {
    "yyyy-MM-dd": "%Y-%m-%d",
    "dd/MM/yyyy": "%d/%m/%Y",
    "MM/dd/yyyy": "%m/%d/%Y",
}
TIME_FORMATS: dict[str, str] = {
    "HH:mm:ss": "%H:%M:%S",
    "hh:mm:ss tt": "%I:%M:%S %p",
}

FORMAT_CHOICES: dict[str, list[dict[str, str]]] = {
    "datetime": [
        {"value": "yyyy-MM-ddTHH:mm:ss", "label": "yyyy-MM-ddTHH:mm:ss (ISO / iVMS mặc định)"},
        {"value": "yyyy-MM-dd HH:mm:ss", "label": "yyyy-MM-dd HH:mm:ss"},
    ],
    "date": [
        {"value": "yyyy-MM-dd", "label": "yyyy-MM-dd"},
        {"value": "dd/MM/yyyy", "label": "dd/MM/yyyy"},
        {"value": "MM/dd/yyyy", "label": "MM/dd/yyyy"},
    ],
    "time": [
        {"value": "HH:mm:ss", "label": "HH:mm:ss (24h — hh:mm:ss)"},
        {"value": "hh:mm:ss tt", "label": "hh:mm:ss AM/PM"},
    ],
}

DEFAULT_FORMAT_OPTIONS: dict[str, str] = {
    "datetime_format": "yyyy-MM-ddTHH:mm:ss",
    "date_format": "yyyy-MM-dd",
    "time_format": "HH:mm:ss",
    "direction_enter": "",
    "direction_exit": "",
}

def get_default_connection() -> dict[str, Any]:
    return {
        "db_type": "SQLServer",
        "host": (settings.sql_server_default_host or "").strip(),
        "port": int(settings.sql_server_default_port or 1433),
        "database": (settings.sql_server_default_database or "").strip(),
        "username": (settings.sql_server_default_username or "").strip(),
        "schema_name": (settings.sql_server_default_schema or "dbo").strip() or "dbo",
        "table_name": (settings.sql_server_default_table or "access_events_log").strip() or "access_events_log",
    }


def _default_table_name() -> str:
    return (settings.sql_server_default_table or "access_events_log").strip() or "access_events_log"


DEFAULT_MAPPING: dict[str, str] = {
    "employee_no": "ID",
    "event_datetime": "datetime",
    "event_date": "date",
    "event_time": "time",
    "direction": "status",
    "device_name": "device",
    "device_serial": "deviceno",
    "person_name": "person_name",
    "card_no": "card",
}


def get_presets() -> dict[str, dict[str, Any]]:
    tbl = _default_table_name()
    sch = (settings.sql_server_default_schema or "dbo").strip() or "dbo"
    return {
        "ivms_standard": {
            "key": "ivms_standard",
            "label": f"iVMS-4200 Standard ({sch}.{tbl}, 9 cột)",
            "table_name": tbl,
            "schema_name": sch,
            "only_valid_auth": True,
            "format_options": dict(DEFAULT_FORMAT_OPTIONS),
            "column_mapping": dict(DEFAULT_MAPPING),
        },
    }


PRESETS: dict[str, dict[str, Any]] = get_presets()

EXIT_DIRECTIONS = {"checkout", "breakout", "overtimeout", "out", "exit"}
ENTER_DIRECTIONS = {"checkin", "breakin", "overtimein", "in", "enter"}

_sync_lock = asyncio.Lock()
_queue_gate = asyncio.Lock()
_drain_task: asyncio.Task | None = None
_drain_status: dict[str, Any] | None = None
_pending_notify_task: asyncio.Task | None = None

# Module-level RAM caches to avoid Windows ODBC Registry scans and full-table COUNT(*) on /status
_drivers_cache: dict[str, Any] | None = None
STATS_COUNT_CACHE_TTL = 10.0
LARGE_TABLE_CACHE_THRESHOLD = 5000
_stats_count_cache: dict[str, Any] | None = None
_stats_refresh_task: asyncio.Task | None = None


def encrypt_password(plain: str) -> str:
    return encrypt_secret(plain)


def decrypt_password(token: str) -> str:
    if not token:
        return (settings.sql_server_default_password or "").strip()
    return decrypt_secret(token)


def _sanitize_error(err: Exception | str, password: str = "") -> str:
    if (
        isinstance(err, Exception)
        and len(getattr(err, "args", ())) >= 2
        and isinstance(err.args[1], (bytes, bytearray))
    ):
        decoded = err.args[1].decode("utf-8", errors="replace").strip()
        msg = f"({err.args[0]}) {decoded}" if err.args[0] is not None else decoded
    else:
        msg = str(err)
    if password and len(password) >= 2:
        msg = msg.replace(password, "***")
    msg = re.sub(r"(PWD|Password)=[^;]+", r"\1=***", msg, flags=re.IGNORECASE)
    return msg[:500]


def validate_identifier(name: str, field_label: str = "Identifier") -> str:
    val = (name or "").strip()
    if not val or not IDENTIFIER_RE.match(val):
        raise ValueError(
            f"{field_label} không hợp lệ: '{val}'. Chỉ cho phép chữ cái, số, dấu gạch dưới và bắt đầu bằng chữ cái hoặc _."
        )
    return val


def normalize_column_mapping(mapping: dict[str, Any] | str | None) -> dict[str, str]:
    if isinstance(mapping, str):
        try:
            mapping = json.loads(mapping)
        except Exception:
            mapping = {}
    if not isinstance(mapping, dict):
        mapping = {}
    out: dict[str, str] = {}
    seen_targets: set[str] = set()
    for spec in FIELD_SPECS:
        key = spec["key"]
        raw = mapping.get(key)
        col = str(raw).strip() if raw is not None else ""
        if col:
            validate_identifier(col, f"Tên cột đích cho '{spec['label']}'")
            low = col.lower()
            if low in seen_targets:
                raise ValueError(f"Tên cột đích bị trùng: '{col}'")
            seen_targets.add(low)
        out[key] = col
    return out


def normalize_format_options(options: dict[str, Any] | str | None) -> dict[str, str]:
    if isinstance(options, str):
        try:
            options = json.loads(options)
        except Exception:
            options = {}
    if not isinstance(options, dict):
        options = {}
    dt_fmt = str(options.get("datetime_format") or DEFAULT_FORMAT_OPTIONS["datetime_format"]).strip()
    if dt_fmt not in DATETIME_FORMATS:
        dt_fmt = DEFAULT_FORMAT_OPTIONS["datetime_format"]
    d_fmt = str(options.get("date_format") or DEFAULT_FORMAT_OPTIONS["date_format"]).strip()
    if d_fmt not in DATE_FORMATS:
        d_fmt = DEFAULT_FORMAT_OPTIONS["date_format"]
    t_fmt = str(options.get("time_format") or DEFAULT_FORMAT_OPTIONS["time_format"]).strip()
    if t_fmt not in TIME_FORMATS:
        t_fmt = DEFAULT_FORMAT_OPTIONS["time_format"]
    dir_enter = str(options.get("direction_enter") if options.get("direction_enter") is not None else "").strip()[:32]
    dir_exit = str(options.get("direction_exit") if options.get("direction_exit") is not None else "").strip()[:32]
    return {
        "datetime_format": dt_fmt,
        "date_format": d_fmt,
        "time_format": t_fmt,
        "direction_enter": dir_enter,
        "direction_exit": dir_exit,
    }


def active_mapped_columns(
    column_mapping: dict[str, str],
    skip_target_columns: set[str] | None = None,
) -> list[tuple[str, str]]:
    """Return ordered list of (source_field_key, target_column_name) for enabled mappings."""
    norm = normalize_column_mapping(column_mapping)
    skip_lower = {c.lower() for c in (skip_target_columns or set())}
    out: list[tuple[str, str]] = []
    for spec in FIELD_SPECS:
        col = norm.get(spec["key"]) or ""
        if col and col.lower() not in skip_lower:
            out.append((spec["key"], col))
    return out


def build_create_table_sql(
    schema_name: str,
    table_name: str,
    column_mapping: dict[str, str],
) -> str:
    schema = validate_identifier(schema_name or "dbo", "Schema")
    table = validate_identifier(table_name or _default_table_name(), "Tên bảng")
    mapped = active_mapped_columns(column_mapping)
    if not mapped:
        raise ValueError("Cần ánh xạ ít nhất 1 cột đích để tạo câu lệnh CREATE TABLE.")

    mapped_lower = {dst.lower() for _, dst in mapped}
    col_lines: list[str] = []
    if "id" not in mapped_lower:
        col_lines.append("    [Id] BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY")
    for src_key, dst_col in mapped:
        sql_type = FIELD_SPEC_MAP[src_key]["sql_type"]
        col_lines.append(f"    [{dst_col}] {sql_type}")
    cols_block = ",\n".join(col_lines)
    return (
        f"IF OBJECT_ID(N'[{schema}].[{table}]', N'U') IS NULL\n"
        f"BEGIN\n"
        f"CREATE TABLE [{schema}].[{table}] (\n"
        f"{cols_block}\n"
        f");\n"
        f"END;"
    )


def has_valid_employee_no(value: Any) -> bool:
    """Return True only when value is a real non-empty employee ID (not None/blank/'--')."""
    if value is None:
        return False
    s = str(value).strip()
    if not s or s in ("--", "-"):
        return False
    return True


def _is_duplicate_key_error(err: Exception) -> bool:
    """Return True when SQL Server reports duplicate PK/unique index (2627 or 2601)."""
    args = getattr(err, "args", ())
    if args and args[0] in (2627, 2601, "23000"):
        return True
    msg = str(err).lower()
    return (
        "(2627)" in msg
        or "(2601)" in msg
        or "violation of primary key" in msg
        or "cannot insert duplicate key" in msg
    )


def build_insert_sql(
    schema_name: str,
    table_name: str,
    column_mapping: dict[str, str],
    placeholder: str = "?",
    identity_columns: set[str] | None = None,
    deduplicate: bool = True,
) -> tuple[str, list[str]]:
    schema = validate_identifier(schema_name or "dbo", "Schema")
    table = validate_identifier(table_name or _default_table_name(), "Tên bảng")
    mapped = active_mapped_columns(column_mapping, skip_target_columns=identity_columns)
    if not mapped:
        raise ValueError("Cần ánh xạ ít nhất 1 cột đích không phải IDENTITY để chèn dữ liệu.")
    cols_sql = ", ".join(f"[{dst}]" for _, dst in mapped)
    ph_sql = ", ".join(placeholder for _ in mapped)
    insert_stmt = f"INSERT INTO [{schema}].[{table}] ({cols_sql}) VALUES ({ph_sql})"
    mapped_dict = dict(mapped)
    insert_keys = [src for src, _ in mapped]

    if deduplicate and "employee_no" in mapped_dict and "event_datetime" in mapped_dict:
        id_col = mapped_dict["employee_no"]
        dt_col = mapped_dict["event_datetime"]
        sql = (
            f"IF NOT EXISTS (SELECT 1 FROM [{schema}].[{table}] "
            f"WHERE [{id_col}] = {placeholder} AND [{dt_col}] = {placeholder}) "
            f"{insert_stmt}"
        )
        return sql, ["employee_no", "event_datetime", *insert_keys]

    return insert_stmt, insert_keys


def reset_drivers_cache() -> None:
    """Clear the cached ODBC/TDS driver detection result (mainly for tests)."""
    global _drivers_cache
    _drivers_cache = None


def detect_available_drivers(use_cache: bool = True) -> dict[str, Any]:
    global _drivers_cache
    if use_cache and _drivers_cache is not None:
        return dict(_drivers_cache)

    odbc_drivers: list[str] = []
    preferred_odbc: str | None = None
    pyodbc_available = False
    pymssql_available = False

    try:
        import pyodbc  # type: ignore

        pyodbc_available = True
        installed = list(pyodbc.drivers())
        odbc_drivers = [d for d in installed if "sql server" in d.lower()]
        for cand in ODBC_DRIVER_PRIORITY:
            if cand in installed:
                preferred_odbc = cand
                break
        if not preferred_odbc and odbc_drivers:
            preferred_odbc = odbc_drivers[0]
    except Exception:
        pass

    try:
        import pymssql  # type: ignore  # noqa: F401

        pymssql_available = True
    except Exception:
        pass

    recommended = "pymssql" if pymssql_available else ("pyodbc" if preferred_odbc else "none")
    result = {
        "pyodbc_available": pyodbc_available,
        "pymssql_available": pymssql_available,
        "odbc_drivers": odbc_drivers,
        "preferred_odbc_driver": preferred_odbc,
        "recommended_backend": recommended,
    }
    if use_cache:
        _drivers_cache = dict(result)
    return result


def _is_odbc_driver_manager_error(err: Exception) -> bool:
    """Return True when a pyodbc exception indicates an ODBC Driver Manager / handle
    initialization failure (such as IM004 SQLAllocHandle on SQL_HANDLE_ENV failed)
    where falling back to pure-TDS pymssql should be attempted."""
    if isinstance(err, (ImportError, ModuleNotFoundError)):
        return True
    if type(err).__name__ == "InterfaceError":
        return True
    args = getattr(err, "args", ())
    if args and isinstance(args[0], str) and args[0].strip().upper() in ODBC_DRIVER_MANAGER_SQLSTATES:
        return True
    msg = str(err).upper()
    return any(
        tok in msg
        for tok in ("IM004", "IM002", "ODBC DRIVER MANAGER", "SQLALLOCHANDLE", "SQL_HANDLE_ENV")
    )


def _connect_pymssql(
    host: str,
    port: int,
    database: str,
    username: str,
    password: str,
    encrypt_connection: bool = False,
    login_timeout: int = 8,
    query_timeout: int = 15,
) -> tuple[Any, str, str]:
    import pymssql  # type: ignore

    connect_kwargs: dict[str, Any] = {
        "server": host,
        "port": int(port),
        "user": username,
        "password": password,
        "database": database,
        "login_timeout": int(login_timeout),
        "timeout": int(query_timeout),
        "charset": "UTF-8",
    }
    if encrypt_connection:
        connect_kwargs["encryption"] = "require"
    conn = pymssql.connect(**connect_kwargs)
    return conn, "pymssql (TDS)", "%s"


def _connect_pyodbc(
    host: str,
    port: int,
    database: str,
    username: str,
    password: str,
    drivers_info: dict[str, Any],
    encrypt_connection: bool = False,
    timeout: int = 8,
) -> tuple[Any, str, str]:
    import pyodbc  # type: ignore

    drv = drivers_info.get("preferred_odbc_driver")
    if not drv:
        raise RuntimeError("Không tìm thấy ODBC Driver cho SQL Server trên máy chủ.")
    parts = [
        f"DRIVER={{{drv}}}",
        f"SERVER={host},{port}",
        f"DATABASE={database}",
        f"UID={username}",
        f"PWD={password}",
    ]
    if "18" in drv or "17" in drv:
        parts.append("Encrypt=yes" if encrypt_connection else "Encrypt=no")
        parts.append("TrustServerCertificate=yes")
    conn_str = ";".join(parts)
    conn = pyodbc.connect(conn_str, timeout=timeout)
    return conn, f"pyodbc ({drv})", "?"


def _open_mssql_connection(
    host: str,
    port: int,
    database: str,
    username: str,
    password: str,
    driver_preference: str = "auto",
    encrypt_connection: bool = False,
    timeout: int = 8,
    query_timeout: int = 15,
) -> tuple[Any, str, str]:
    """Open a synchronous SQL Server connection.

    Prioritizes pure-TDS ``pymssql`` (avoids Windows ODBC Driver Manager IM004
    failures in background processes) and falls back cleanly between ``pymssql``
    and ``pyodbc``.

    Returns (connection, backend_label, param_placeholder).
    """
    host = (host or "").strip()
    database = (database or "").strip()
    username = (username or "").strip()
    port = int(port or 1433)
    if not host or not database or not username:
        raise ValueError("Thiếu thông tin kết nối SQL Server (Host, Database, Username).")

    drivers_info = detect_available_drivers(use_cache=False)
    pref = (driver_preference or "auto").strip().lower()

    if pref == "pymssql":
        return _connect_pymssql(
            host=host,
            port=port,
            database=database,
            username=username,
            password=password,
            encrypt_connection=encrypt_connection,
            login_timeout=timeout,
            query_timeout=query_timeout,
        )

    if pref == "pyodbc":
        try:
            return _connect_pyodbc(
                host=host,
                port=port,
                database=database,
                username=username,
                password=password,
                drivers_info=drivers_info,
                encrypt_connection=encrypt_connection,
                timeout=timeout,
            )
        except Exception as odbc_err:
            if drivers_info.get("pymssql_available") and (
                _is_odbc_driver_manager_error(odbc_err)
                or not drivers_info.get("preferred_odbc_driver")
            ):
                logger.warning(
                    "pyodbc connection failed (%s); falling back to pymssql (TDS)",
                    _sanitize_error(odbc_err, password),
                )
                conn, _, ph = _connect_pymssql(
                    host=host,
                    port=port,
                    database=database,
                    username=username,
                    password=password,
                    encrypt_connection=encrypt_connection,
                    login_timeout=timeout,
                    query_timeout=query_timeout,
                )
                return conn, "pymssql (TDS, fallback từ pyodbc)", ph
            raise

    # Default ("auto"): prefer pymssql (TDS), fall back to pyodbc if pymssql is unavailable.
    if drivers_info.get("pymssql_available"):
        try:
            return _connect_pymssql(
                host=host,
                port=port,
                database=database,
                username=username,
                password=password,
                encrypt_connection=encrypt_connection,
                login_timeout=timeout,
                query_timeout=query_timeout,
            )
        except (ImportError, ModuleNotFoundError):
            logger.warning("pymssql unavailable at connect time; falling back to pyodbc")

    return _connect_pyodbc(
        host=host,
        port=port,
        database=database,
        username=username,
        password=password,
        drivers_info=drivers_info,
        encrypt_connection=encrypt_connection,
        timeout=timeout,
    )


def _inspect_table_columns_sync(cur: Any, schema: str, table: str, ph: str) -> dict[str, dict[str, Any]]:
    """Inspect SQL Server INFORMATION_SCHEMA.COLUMNS + IsIdentity + IS_NULLABLE for target table."""
    cur.execute(
        f"SELECT COLUMN_NAME, DATA_TYPE, "
        f"COLUMNPROPERTY(OBJECT_ID(QUOTENAME(TABLE_SCHEMA) + '.' + QUOTENAME(TABLE_NAME)), COLUMN_NAME, 'IsIdentity') AS IsIdentity, "
        f"IS_NULLABLE "
        f"FROM INFORMATION_SCHEMA.COLUMNS "
        f"WHERE TABLE_SCHEMA = {ph} AND TABLE_NAME = {ph}",
        (schema, table),
    )
    rows = cur.fetchall() or []
    meta: dict[str, dict[str, Any]] = {}
    for row in rows:
        col_name = str(row[0])
        data_type = str(row[1]) if len(row) > 1 and row[1] is not None else ""
        is_ident = bool(row[2]) if len(row) > 2 and row[2] is not None else False
        is_nullable = (
            str(row[3]).strip().upper() != "NO"
            if len(row) > 3 and row[3] is not None
            else True
        )
        meta[col_name.lower()] = {
            "name": col_name,
            "data_type": data_type,
            "is_identity": is_ident,
            "is_nullable": is_nullable,
        }
    return meta


async def get_or_create_config(db: AsyncSession) -> ThirdPartyDbConfig:
    res = await db.execute(select(ThirdPartyDbConfig).where(ThirdPartyDbConfig.name == "default"))
    cfg = res.scalar_one_or_none()
    if cfg is not None:
        return cfg
    defaults = get_default_connection()
    default_pw_enc = (
        encrypt_password(settings.sql_server_default_password)
        if settings.sql_server_default_password
        else ""
    )
    cfg = ThirdPartyDbConfig(
        name="default",
        enabled=False,
        db_type=defaults["db_type"],
        host=defaults["host"],
        port=defaults["port"],
        database=defaults["database"],
        username=defaults["username"],
        password_encrypted=default_pw_enc,
        schema_name=defaults["schema_name"],
        table_name=defaults["table_name"],
        only_valid_auth=True,
        driver_preference="auto",
        encrypt_connection=False,
        direction_default="",
        column_mapping=json.dumps(DEFAULT_MAPPING),
        format_options=json.dumps(DEFAULT_FORMAT_OPTIONS),
    )
    db.add(cfg)
    await db.flush()
    await db.refresh(cfg)
    return cfg


def parse_config_mapping(cfg: ThirdPartyDbConfig) -> dict[str, str]:
    try:
        raw = json.loads(cfg.column_mapping or "{}")
    except Exception:
        raw = {}
    out: dict[str, str] = {}
    for spec in FIELD_SPECS:
        k = spec["key"]
        out[k] = str(raw.get(k) or "").strip()
    return out


def parse_config_formats(cfg: ThirdPartyDbConfig) -> dict[str, str]:
    return normalize_format_options(getattr(cfg, "format_options", None))


def serialize_config(cfg: ThirdPartyDbConfig) -> dict[str, Any]:
    """Serialize config without ever exposing plaintext password."""
    mapping = parse_config_mapping(cfg)
    formats = parse_config_formats(cfg)
    preview_create = ""
    try:
        preview_create = build_create_table_sql(cfg.schema_name, cfg.table_name, mapping)
    except ValueError:
        preview_create = ""
    return {
        "id": cfg.id,
        "enabled": bool(cfg.enabled),
        "db_type": cfg.db_type or "SQLServer",
        "host": cfg.host or "",
        "port": int(cfg.port or 1433),
        "database": cfg.database or "",
        "username": cfg.username or "",
        "has_password": bool(cfg.password_encrypted or settings.sql_server_default_password),
        "schema_name": cfg.schema_name or "dbo",
        "table_name": cfg.table_name or _default_table_name(),
        "only_valid_auth": bool(cfg.only_valid_auth),
        "driver_preference": cfg.driver_preference or "auto",
        "encrypt_connection": bool(cfg.encrypt_connection),
        "direction_default": cfg.direction_default or "",
        "column_mapping": mapping,
        "format_options": formats,
        "create_table_sql": preview_create,
        "last_sync_at": cfg.last_sync_at.isoformat() if cfg.last_sync_at else None,
        "last_sync_error": cfg.last_sync_error,
        "last_test_at": cfg.last_test_at.isoformat() if cfg.last_test_at else None,
        "last_test_ok": cfg.last_test_ok,
        "last_test_message": cfg.last_test_message,
    }


async def update_config(db: AsyncSession, data: dict[str, Any]) -> ThirdPartyDbConfig:
    cfg = await get_or_create_config(db)
    if "enabled" in data:
        cfg.enabled = bool(data["enabled"])
    if "host" in data:
        cfg.host = str(data.get("host") or "").strip()[:255]
    if "port" in data:
        try:
            p = int(data.get("port") or 1433)
        except (TypeError, ValueError):
            raise ValueError("Cổng SQL Server không hợp lệ")
        if p < 1 or p > 65535:
            raise ValueError("Cổng SQL Server phải nằm trong 1..65535")
        cfg.port = p
    if "database" in data:
        cfg.database = str(data.get("database") or "").strip()[:128]
    if "username" in data:
        cfg.username = str(data.get("username") or "").strip()[:128]
    if data.get("password") not in (None, ""):
        cfg.password_encrypted = encrypt_password(str(data["password"]))
    elif data.get("clear_password"):
        cfg.password_encrypted = ""
    if "schema_name" in data:
        cfg.schema_name = validate_identifier(str(data.get("schema_name") or "dbo"), "Schema")
    if "table_name" in data:
        cfg.table_name = validate_identifier(str(data.get("table_name") or _default_table_name()), "Tên bảng")
    if "only_valid_auth" in data:
        cfg.only_valid_auth = bool(data["only_valid_auth"])
    if "driver_preference" in data:
        pref = str(data.get("driver_preference") or "auto").strip().lower()
        if pref not in ("auto", "pyodbc", "pymssql"):
            raise ValueError("Driver preference không hợp lệ")
        cfg.driver_preference = pref
    if "encrypt_connection" in data:
        cfg.encrypt_connection = bool(data["encrypt_connection"])
    if "direction_default" in data:
        cfg.direction_default = str(data.get("direction_default") or "").strip()[:32]
    if "column_mapping" in data:
        norm = normalize_column_mapping(data["column_mapping"])
        if cfg.enabled and not active_mapped_columns(norm):
            raise ValueError("Khi bật đồng bộ SQL Server, cần ánh xạ ít nhất 1 cột đích.")
        cfg.column_mapping = json.dumps(norm, ensure_ascii=False)
    if "format_options" in data:
        fmts = normalize_format_options(data["format_options"])
        cfg.format_options = json.dumps(fmts, ensure_ascii=False)

    if cfg.enabled:
        if not cfg.host or not cfg.database or not cfg.username:
            raise ValueError("Khi bật đồng bộ SQL Server, cần nhập đủ Host, Database và Username.")
        if not active_mapped_columns(parse_config_mapping(cfg)):
            raise ValueError("Khi bật đồng bộ SQL Server, cần ánh xạ ít nhất 1 cột đích.")

    await db.flush()
    await db.refresh(cfg)
    return cfg


def _test_connection_sync(
    host: str,
    port: int,
    database: str,
    username: str,
    password: str,
    schema_name: str,
    table_name: str,
    column_mapping: dict[str, str],
    driver_preference: str,
    encrypt_connection: bool,
) -> dict[str, Any]:
    schema = validate_identifier(schema_name or "dbo", "Schema")
    table = validate_identifier(table_name or _default_table_name(), "Tên bảng")
    mapped = active_mapped_columns(column_mapping)

    conn = None
    try:
        conn, backend, ph = _open_mssql_connection(
            host=host,
            port=port,
            database=database,
            username=username,
            password=password,
            driver_preference=driver_preference,
            encrypt_connection=encrypt_connection,
        )
        cur = conn.cursor()
        cur.execute("SELECT @@VERSION")
        ver_row = cur.fetchone()
        server_version = (str(ver_row[0]).splitlines()[0]) if ver_row and ver_row[0] else "SQL Server"

        cur.execute(
            f"SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = {ph} AND TABLE_NAME = {ph}",
            (schema, table),
        )
        table_exists = bool((cur.fetchone() or [0])[0])

        existing_columns: list[str] = []
        missing_columns: list[str] = []
        identity_columns: list[str] = []
        if table_exists:
            col_meta = _inspect_table_columns_sync(cur, schema, table, ph)
            existing_columns = [m["name"] for m in col_meta.values()]
            for _, dst_col in mapped:
                info = col_meta.get(dst_col.lower())
                if info is None:
                    missing_columns.append(dst_col)
                elif info["is_identity"]:
                    identity_columns.append(info["name"])
        else:
            missing_columns = [dst_col for _, dst_col in mapped]

        msg = f"Kết nối thành công ({backend})."
        if not table_exists:
            msg += f" Bảng [{schema}].[{table}] chưa tồn tại (có thể bấm 'Tạo bảng trên SQL Server')."
        elif missing_columns:
            msg += f" Bảng tồn tại nhưng thiếu cột: {', '.join(missing_columns)}."
        else:
            msg += f" Bảng [{schema}].[{table}] và toàn bộ {len(mapped)} cột ánh xạ đều hợp lệ."
        if identity_columns:
            msg += f" Cột IDENTITY tự tăng ({', '.join(identity_columns)}) sẽ tự động bỏ qua khi INSERT giống iVMS-4200."

        return {
            "ok": True,
            "connected": True,
            "backend": backend,
            "server_version": server_version,
            "table_exists": table_exists,
            "existing_columns": existing_columns,
            "missing_columns": missing_columns,
            "identity_columns": identity_columns,
            "message": msg,
        }
    except Exception as e:
        return {
            "ok": False,
            "connected": False,
            "backend": driver_preference,
            "table_exists": False,
            "existing_columns": [],
            "missing_columns": [dst for _, dst in mapped],
            "identity_columns": [],
            "message": _sanitize_error(e, password),
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


async def test_connection(db: AsyncSession, override: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = await get_or_create_config(db)
    ov = override or {}
    host = str(ov.get("host") if ov.get("host") is not None else cfg.host).strip()
    port = int(ov.get("port") if ov.get("port") is not None else (cfg.port or 1433))
    database = str(ov.get("database") if ov.get("database") is not None else cfg.database).strip()
    username = str(ov.get("username") if ov.get("username") is not None else cfg.username).strip()
    raw_pw = ov.get("password")
    password = str(raw_pw) if raw_pw not in (None, "") else decrypt_password(cfg.password_encrypted)
    schema_name = str(ov.get("schema_name") if ov.get("schema_name") is not None else cfg.schema_name)
    table_name = str(ov.get("table_name") if ov.get("table_name") is not None else cfg.table_name)
    mapping = (
        normalize_column_mapping(ov["column_mapping"])
        if ov.get("column_mapping") is not None
        else parse_config_mapping(cfg)
    )
    driver_pref = str(ov.get("driver_preference") if ov.get("driver_preference") is not None else cfg.driver_preference)
    encrypt_conn = bool(ov.get("encrypt_connection") if ov.get("encrypt_connection") is not None else cfg.encrypt_connection)

    result = await asyncio.to_thread(
        _test_connection_sync,
        host, port, database, username, password,
        schema_name, table_name, mapping, driver_pref, encrypt_conn,
    )
    cfg.last_test_at = datetime.now(timezone.utc)
    cfg.last_test_ok = bool(result["ok"])
    cfg.last_test_message = result["message"][:500]
    await db.flush()
    return result


def _create_table_sync(
    host: str,
    port: int,
    database: str,
    username: str,
    password: str,
    ddl: str,
    driver_preference: str,
    encrypt_connection: bool,
) -> dict[str, Any]:
    conn = None
    try:
        conn, backend, _ = _open_mssql_connection(
            host=host,
            port=port,
            database=database,
            username=username,
            password=password,
            driver_preference=driver_preference,
            encrypt_connection=encrypt_connection,
        )
        cur = conn.cursor()
        cur.execute(ddl)
        conn.commit()
        return {"ok": True, "backend": backend, "message": "Đã tạo (hoặc xác nhận) bảng thành công trên SQL Server."}
    except Exception as e:
        return {"ok": False, "message": _sanitize_error(e, password)}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


async def create_target_table(db: AsyncSession) -> dict[str, Any]:
    cfg = await get_or_create_config(db)
    mapping = parse_config_mapping(cfg)
    ddl = build_create_table_sql(cfg.schema_name, cfg.table_name, mapping)
    password = decrypt_password(cfg.password_encrypted)
    res = await asyncio.to_thread(
        _create_table_sync,
        cfg.host, int(cfg.port or 1433), cfg.database, cfg.username, password,
        ddl, cfg.driver_preference, bool(cfg.encrypt_connection),
    )
    res["sql"] = ddl
    return res


def _build_folder_paths(folders: list[PersonFolder]) -> dict[int, str]:
    by_id = {f.id: f for f in folders}
    cache: dict[int, str] = {}

    def resolve(fid: int, seen: set[int] | None = None) -> str:
        if fid in cache:
            return cache[fid]
        seen = seen or set()
        if fid in seen:
            return ""
        seen.add(fid)
        f = by_id.get(fid)
        if f is None:
            return ""
        if f.parent_id and f.parent_id in by_id:
            parent_path = resolve(f.parent_id, seen)
            path = f"{parent_path}/{f.name}" if parent_path else f.name
        else:
            path = f.name
        cache[fid] = path
        return path

    for f in folders:
        resolve(f.id)
    return cache


def _extract_direction(
    ev: AccessEvent,
    format_options: dict[str, str],
    default_direction: str = "",
) -> str:
    """Resolve Enter/Exit direction string matching iVMS-4200 'Enter [ ] Exit [ ]' behavior."""
    enter_val = format_options.get("direction_enter", "")
    exit_val = format_options.get("direction_exit", "")
    raw_dir = ""
    if ev.raw_payload:
        try:
            raw = json.loads(ev.raw_payload)
            if isinstance(raw, dict):
                att = raw.get("attendanceStatus") or raw.get("direction") or ""
                if isinstance(att, str):
                    raw_dir = att.strip().lower()
        except Exception:
            pass

    if raw_dir in EXIT_DIRECTIONS:
        return exit_val if exit_val != "" else (default_direction if default_direction else "")
    if raw_dir in ENTER_DIRECTIONS:
        return enter_val if enter_val != "" else (default_direction if default_direction else "")
    # Unspecified direction: use enter_val if configured, else default_direction ("" by default)
    if enter_val != "":
        return enter_val
    return default_direction or ""


def extract_event_values(
    ev: AccessEvent,
    device_map: dict[int, Device],
    person_by_emp: dict[str, Person] | None = None,
    person_by_card: dict[str, Person] | None = None,
    folder_paths: dict[int, str] | None = None,
    employee_dept_map: dict[str, str] | None = None,
    format_options: dict[str, str] | None = None,
    default_direction: str = "",
) -> dict[str, Any]:
    """Build enriched SQL Server row values for an AccessEvent using configured iVMS-4200 formats."""
    fmts = normalize_format_options(format_options)
    person_by_emp = person_by_emp or {}
    person_by_card = person_by_card or {}
    folder_paths = folder_paths or {}
    employee_dept_map = employee_dept_map or {}

    local_dt = to_local(ev.event_time or ev.timestamp, settings.timezone)
    dev = device_map.get(ev.device_id) if ev.device_id else None

    emp_no = (ev.employee_no or "").strip()
    if not has_valid_employee_no(emp_no):
        emp_no = ""
    card_no = (ev.card_no or "").strip()
    person_name = (ev.person_name or "").strip()

    # Auto-enrich missing employee_no, person_name, and card_no from local Person / PersonCard
    person = person_by_emp.get(emp_no) if emp_no else None
    if person is None and card_no:
        person = person_by_card.get(card_no)
    if person is not None:
        if not emp_no and has_valid_employee_no(person.employee_no):
            emp_no = str(person.employee_no).strip()
        if not person_name:
            person_name = (person.full_name or "").strip()
        if not card_no and person.cards:
            card_no = (person.cards[0].card_no or "").strip()

    if not has_valid_employee_no(emp_no):
        emp_no = ""

    dept = ""
    if person is not None and person.folder_id and person.folder_id in folder_paths:
        dept = folder_paths[person.folder_id]
    elif emp_no and emp_no in employee_dept_map:
        dept = employee_dept_map[emp_no]

    dt_fmt = DATETIME_FORMATS.get(fmts["datetime_format"], "%Y-%m-%dT%H:%M:%S")
    d_fmt = DATE_FORMATS.get(fmts["date_format"], "%Y-%m-%d")
    t_fmt = TIME_FORMATS.get(fmts["time_format"], "%H:%M:%S")

    event_type_val = ev.verify_mode or ev.event_label or ev.event_type or ""
    return {
        "employee_no": emp_no or None,
        "person_name": person_name or "",
        "department_name": dept or None,
        "card_no": card_no or "",
        "event_datetime": local_dt.strftime(dt_fmt),
        "event_date": local_dt.strftime(d_fmt),
        "event_time": local_dt.strftime(t_fmt),
        "direction": _extract_direction(ev, fmts, default_direction=default_direction),
        "device_name": (ev.device_name or (dev.name if dev else "") or "").strip(),
        "device_ip": (dev.host if dev else None),
        "device_serial": (dev.serial if dev and dev.serial else "").strip(),
        "door_no": ev.door_no,
        "event_type": event_type_val[:128] or None,
    }


def _coerce_param_value(
    key: str,
    val: Any,
    target_col: str | None,
    non_nullable_cols: set[str],
) -> Any:
    if val is None:
        if key in STRING_EMPTY_FALLBACK_KEYS:
            return ""
        if target_col and target_col.lower() in non_nullable_cols:
            return ""
    return val


def _push_batch_sync(
    host: str,
    port: int,
    database: str,
    username: str,
    password: str,
    schema_name: str,
    table_name: str,
    column_mapping: dict[str, str],
    driver_preference: str,
    encrypt_connection: bool,
    rows: list[tuple[int, dict[str, Any]]],
) -> dict[str, Any]:
    """Insert a batch of (event_id, value_dict) rows into SQL Server.

    - Skips rows lacking a valid employee_no when ID is not an IDENTITY column.
    - Deduplicates via IF NOT EXISTS (ID + datetime) to avoid double-inserting iVMS-4200 history.
    - Commits in chunks of BATCH_COMMIT_SIZE on a single connection with row-level fallback on error.
    """
    conn = None
    succeeded_ids: list[int] = []
    skipped_no_id_ids: list[int] = []
    failed: dict[int, str] = {}
    conn_error: str | None = None
    skipped_identity: list[str] = []
    try:
        conn, backend, ph = _open_mssql_connection(
            host=host,
            port=port,
            database=database,
            username=username,
            password=password,
            driver_preference=driver_preference,
            encrypt_connection=encrypt_connection,
        )
        cur = conn.cursor()

        # Inspect target table IDENTITY and NOT NULL columns (safe fallback for minimal mocks)
        identity_cols: set[str] = set()
        non_nullable_cols: set[str] = set()
        try:
            col_meta = _inspect_table_columns_sync(cur, schema_name, table_name, ph)
            for col_low, info in col_meta.items():
                if info.get("is_identity"):
                    identity_cols.add(info["name"])
                if info.get("is_nullable") is False:
                    non_nullable_cols.add(col_low)
        except Exception as meta_err:
            logger.debug("Skipping SQL Server column introspection: %s", meta_err)

        skipped_identity = sorted(identity_cols)
        norm_mapping = normalize_column_mapping(column_mapping)
        sql, source_keys = build_insert_sql(
            schema_name, table_name, norm_mapping,
            placeholder=ph, identity_columns=identity_cols, deduplicate=True,
        )
        require_employee_id = "employee_no" in source_keys

        # Prepare validated parameter tuples
        prepared: list[tuple[int, tuple[Any, ...]]] = []
        for ev_id, values in rows:
            if require_employee_id and not has_valid_employee_no(values.get("employee_no")):
                skipped_no_id_ids.append(ev_id)
                continue
            params = tuple(
                _coerce_param_value(k, values.get(k), norm_mapping.get(k), non_nullable_cols)
                for k in source_keys
            )
            prepared.append((ev_id, params))

        # Execute & commit in chunks on the same connection; fall back per-row if a chunk fails
        for start in range(0, len(prepared), BATCH_COMMIT_SIZE):
            chunk = prepared[start:start + BATCH_COMMIT_SIZE]
            try:
                for _, params in chunk:
                    cur.execute(sql, params)
                conn.commit()
                succeeded_ids.extend(ev_id for ev_id, _ in chunk)
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                for ev_id, params in chunk:
                    try:
                        cur.execute(sql, params)
                        conn.commit()
                        succeeded_ids.append(ev_id)
                    except Exception as row_err:
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                        if _is_duplicate_key_error(row_err):
                            succeeded_ids.append(ev_id)
                        else:
                            failed[ev_id] = _sanitize_error(row_err, password)

        return {
            "ok": len(failed) == 0,
            "backend": backend,
            "succeeded_ids": succeeded_ids,
            "skipped_no_id_ids": skipped_no_id_ids,
            "failed": failed,
            "skipped_identity": skipped_identity,
            "conn_error": None,
        }
    except Exception as e:
        conn_error = _sanitize_error(e, password)
        for ev_id, _ in rows:
            if ev_id not in succeeded_ids and ev_id not in skipped_no_id_ids and ev_id not in failed:
                failed[ev_id] = conn_error
        return {
            "ok": False,
            "backend": driver_preference,
            "succeeded_ids": succeeded_ids,
            "skipped_no_id_ids": skipped_no_id_ids,
            "failed": failed,
            "skipped_identity": skipped_identity,
            "conn_error": conn_error,
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _unsynced_filter(only_valid_auth: bool):
    """Filter matching partial covering index ix_access_events_sql_pending (WHERE sql_synced = 0)."""
    conds = [AccessEvent.sql_synced == False]  # noqa: E712 — compiles to '= 0' to hit SQLite partial index
    if only_valid_auth:
        conds.append(AccessEvent.event_type == "ACCESS_GRANTED")
    return conds


def _error_present_clause():
    """Literal predicate matching partial index ix_access_events_sql_errors."""
    return text("access_events.sql_sync_error IS NOT NULL AND access_events.sql_sync_error != ''")


def _session_db_key(db: AsyncSession) -> str:
    try:
        bind = db.get_bind()
        url = getattr(bind, "url", None)
        if url is not None:
            return str(url)
    except Exception:
        pass
    return settings.database_url


def invalidate_stats_cache() -> None:
    global _stats_count_cache
    _stats_count_cache = None


def record_ingested_event(delta: int = 1) -> None:
    """Keep cached total_events fresh without re-scanning 1.8M+ rows."""
    if _stats_count_cache is not None and delta:
        _stats_count_cache["total_events"] = max(0, int(_stats_count_cache["total_events"]) + int(delta))


def record_synced_events(delta: int) -> None:
    """Keep cached synced_count fresh immediately after a sync batch commits."""
    if _stats_count_cache is not None and delta:
        total = int(_stats_count_cache["total_events"])
        _stats_count_cache["synced_count"] = min(total, max(0, int(_stats_count_cache["synced_count"]) + int(delta)))


async def _compute_total_and_synced_counts(db: AsyncSession) -> tuple[int, int]:
    """Compute (total_events, synced_count) using covering indexes (no full table scan)."""
    total_events = (await db.execute(select(func.count(AccessEvent.id)))).scalar() or 0
    unsynced_all = (await db.execute(
        select(func.count(AccessEvent.id)).where(AccessEvent.sql_synced == False)  # noqa: E712
    )).scalar() or 0
    synced_count = max(0, int(total_events) - int(unsynced_all))
    return int(total_events), int(synced_count)


async def _refresh_stats_count_cache_bg() -> None:
    global _stats_count_cache
    try:
        async with async_session_factory() as db:
            db_key = _session_db_key(db)
            total_events, synced_count = await _compute_total_and_synced_counts(db)
            _stats_count_cache = {
                "db_key": db_key,
                "total_events": total_events,
                "synced_count": synced_count,
                "updated_at": time.monotonic(),
            }
    except asyncio.CancelledError:
        pass
    except Exception as e:
        logger.debug("Background stats count refresh failed: %s", e)


def _schedule_stats_count_refresh() -> None:
    global _stats_refresh_task
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if _stats_refresh_task is not None and not _stats_refresh_task.done():
        return
    _stats_refresh_task = loop.create_task(_refresh_stats_count_cache_bg())


async def warm_caches() -> None:
    """Pre-warm driver detection and aggregate event counts at startup."""
    await asyncio.to_thread(detect_available_drivers, True)
    await _refresh_stats_count_cache_bg()


def warm_caches_in_background() -> None:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    loop.create_task(warm_caches())


def drain_status():
    return dict(_drain_status) if _drain_status else None


def draining():
    return _drain_task is not None and not _drain_task.done()


async def sync_and_commit(db, **kwargs):
    """Keep normal writers serialized through the commit visible to a new run."""
    async with _queue_gate:
        result = await sync_pending_events(db, **kwargs)
        await db.commit()
        return result


def _target_settings(cfg):
    # Compare in memory only. Never send credentials to the browser or audit.
    return tuple(getattr(cfg, k) for k in (
        "host", "port", "database", "username", "password_encrypted", "schema_name",
        "table_name", "only_valid_auth", "column_mapping", "format_options",
        "direction_default", "driver_preference", "encrypt_connection",
    ))


async def start_drain(db, actor: str):
    """Snapshot actual eligible IDs, including when new events arrive backdated."""
    global _drain_task, _drain_status
    from app.services import audit_service, backup_service

    async with _queue_gate:
        if draining():
            return drain_status()
        if backup_service.is_restore_in_progress():
            raise ValueError("Đang khôi phục dữ liệu.")
        cfg = await get_or_create_config(db)
        settings_snapshot = _target_settings(cfg)
        ids = (await db.scalars(
            select(AccessEvent.id).where(*_unsynced_filter(bool(cfg.only_valid_auth)))
            .order_by(AccessEvent.timestamp, AccessEvent.id)
        )).all()
        run = dict(id=uuid.uuid4().hex, state="running" if ids else "completed",
                   total=len(ids), processed=0, remaining=len(ids), failed=0,
                   skipped_no_id=0, message="", started_at=datetime.now(timezone.utc).isoformat())
        await audit_service.log(db, actor, "SQL_SERVER_SYNC_ALL", "third_party_db", "default",
                                f"run={run['id']} total={len(ids)}")
        await db.commit()
        _drain_status = run
        if ids:
            _drain_task = asyncio.create_task(_drain(ids, settings_snapshot, run))
        return drain_status()


async def _drain(ids, settings_snapshot, run):
    try:
        for offset in range(0, len(ids), 500):
            batch = ids[offset:offset + 500]
            async with async_session_factory() as db:
                cfg = await get_or_create_config(db)
                if _target_settings(cfg) != settings_snapshot:
                    run.update(state="stopped", message="Cấu hình SQL đã thay đổi.")
                    return
                res = await sync_pending_events(db, limit=500, force=True, event_ids=batch)
                await db.commit()
            skipped = res.get("skipped_no_id", 0)
            done = res.get("synced", 0) + skipped
            run["processed"] += done
            run["remaining"] -= done
            run["skipped_no_id"] += skipped
            run["failed"] += res.get("failed", 0)
            if res.get("status") != "ok" or run["failed"]:
                message = {
                    "skipped": "Đang khôi phục dữ liệu.",
                    "unconfigured": "Kiểm tra cấu hình SQL Server.",
                }.get(res.get("status"), "Lỗi đẩy SQL. Kiểm tra kết nối và bản ghi lỗi.")
                run.update(state="stopped", message=message)
                return
            if done != len(batch):
                run.update(state="stopped", message="Lô không tiến triển đầy đủ. Kiểm tra hàng chờ.")
                return
        run.update(state="completed")
    except asyncio.CancelledError:
        run.update(state="stopped", message="Tác vụ bị ngắt.")
        raise
    except Exception as exc:
        invalidate_stats_cache()
        logger.warning("SQL drain %s stopped (%s)", run["id"], type(exc).__name__)
        run.update(state="stopped", message="Không thể hoàn tất lô. Kiểm tra nhật ký máy chủ.")


async def finish_drain():
    if draining():
        await asyncio.shield(_drain_task)


async def sync_pending_events(
    db: AsyncSession,
    limit: int = 500,
    force: bool = False,
    *,
    event_ids: list[int] | None = None,
) -> dict[str, Any]:
    """Push unsynced AccessEvent records to configured SQL Server."""
    from app.services import backup_service
    if draining() and asyncio.current_task() is not _drain_task:
        return {"status": "busy", "synced": 0, "failed": 0, "pending": 0}
    if backup_service.is_restore_in_progress():
        return {"status": "skipped", "synced": 0, "skipped_no_id": 0, "failed": 0, "pending": 0}
    async with _sync_lock:
        if draining() and asyncio.current_task() is not _drain_task:
            return {"status": "busy", "synced": 0, "failed": 0, "pending": 0}
        cfg = await get_or_create_config(db)
        if not cfg.enabled and not force:
            return {"status": "disabled", "synced": 0, "skipped_no_id": 0, "failed": 0, "pending": 0}
        if not cfg.host or not cfg.database or not cfg.username:
            return {"status": "unconfigured", "synced": 0, "skipped_no_id": 0, "failed": 0, "error": "Chưa cấu hình đầy đủ SQL Server"}

        mapping = parse_config_mapping(cfg)
        formats = parse_config_formats(cfg)
        if not active_mapped_columns(mapping):
            return {"status": "unconfigured", "synced": 0, "skipped_no_id": 0, "failed": 0, "error": "Chưa ánh xạ cột nào"}

        conds = _unsynced_filter(bool(cfg.only_valid_auth))
        if event_ids is not None:
            conds.append(AccessEvent.id.in_(event_ids))
        events = list((await db.execute(
            select(AccessEvent)
            .where(*conds)
            .order_by(AccessEvent.timestamp.asc(), AccessEvent.id.asc())
            .limit(max(1, min(int(limit or 500), 2000)))
        )).scalars().all())

        if not events:
            return {"status": "ok", "synced": 0, "skipped_no_id": 0, "failed": 0, "pending": 0}

        # Preload devices, persons (+ cards by employee_no & card_no)
        device_ids = {e.device_id for e in events if e.device_id}
        device_map: dict[int, Device] = {}
        if device_ids:
            devs = (await db.execute(select(Device).where(Device.id.in_(device_ids)))).scalars().all()
            device_map = {d.id: d for d in devs}

        emp_nos = {str(e.employee_no).strip() for e in events if has_valid_employee_no(e.employee_no)}
        card_nos = {str(e.card_no).strip() for e in events if e.card_no and str(e.card_no).strip()}
        person_by_emp: dict[str, Person] = {}
        person_by_card: dict[str, Person] = {}

        if emp_nos:
            persons = (await db.execute(
                select(Person).where(Person.employee_no.in_(emp_nos))
            )).scalars().all()
            for p in persons:
                person_by_emp[p.employee_no] = p
                for c in (p.cards or []):
                    person_by_card[c.card_no] = p

        missing_cards = [c for c in card_nos if c not in person_by_card]
        if missing_cards:
            card_rows = (await db.execute(
                select(PersonCard).where(PersonCard.card_no.in_(missing_cards))
            )).scalars().all()
            pids = {c.person_id for c in card_rows}
            if pids:
                extra_persons = (await db.execute(select(Person).where(Person.id.in_(pids)))).scalars().all()
                by_pid = {p.id: p for p in extra_persons}
                for c in card_rows:
                    p = by_pid.get(c.person_id)
                    if p is not None:
                        person_by_card[c.card_no] = p
                        person_by_emp.setdefault(p.employee_no, p)

        now = datetime.now(timezone.utc)
        rows_payload: list[tuple[int, dict[str, Any]]] = []
        skipped_no_id_events: list[AccessEvent] = []

        for ev in events:
            vals = extract_event_values(
                ev,
                device_map=device_map,
                person_by_emp=person_by_emp,
                person_by_card=person_by_card,
                format_options=formats,
                default_direction=cfg.direction_default or "",
            )
            # Never INSERT events without a real employee ID into target table; mark handled cleanly
            if not has_valid_employee_no(vals.get("employee_no")):
                skipped_no_id_events.append(ev)
                continue
            rows_payload.append((ev.id, vals))

        for ev in skipped_no_id_events:
            ev.sql_synced = True
            ev.sql_synced_at = now
            ev.sql_sync_error = None

        if not rows_payload:
            await db.flush()
            if skipped_no_id_events:
                record_synced_events(len(skipped_no_id_events))
            remaining = (await db.execute(
                select(func.count(AccessEvent.id)).where(*conds)
            )).scalar() or 0
            return {
                "status": "ok",
                "synced": 0,
                "skipped_no_id": len(skipped_no_id_events),
                "failed": 0,
                "pending": remaining,
                "skipped_identity": [],
                "error": None,
            }

        password = decrypt_password(cfg.password_encrypted)
        batch_res = await asyncio.to_thread(
            _push_batch_sync,
            cfg.host, int(cfg.port or 1433), cfg.database, cfg.username, password,
            cfg.schema_name or "dbo", cfg.table_name or _default_table_name(),
            mapping, cfg.driver_preference or "auto", bool(cfg.encrypt_connection),
            rows_payload,
        )

        ev_by_id = {ev.id: ev for ev in events}
        for ev_id in batch_res["succeeded_ids"]:
            ev = ev_by_id.get(ev_id)
            if ev is not None:
                ev.sql_synced = True
                ev.sql_synced_at = now
                ev.sql_sync_error = None

        extra_skipped_no_id = batch_res.get("skipped_no_id_ids") or []
        for ev_id in extra_skipped_no_id:
            ev = ev_by_id.get(ev_id)
            if ev is not None:
                ev.sql_synced = True
                ev.sql_synced_at = now
                ev.sql_sync_error = None

        last_err: str | None = batch_res.get("conn_error")
        for ev_id, err_msg in batch_res["failed"].items():
            ev = ev_by_id.get(ev_id)
            if ev is not None:
                ev.sql_synced = False
                ev.sql_sync_error = err_msg[:500]
            if not last_err:
                last_err = err_msg

        if batch_res["succeeded_ids"]:
            cfg.last_sync_at = now
        cfg.last_sync_error = last_err[:500] if last_err else None
        await db.flush()
        total_marked_synced = len(batch_res["succeeded_ids"]) + len(skipped_no_id_events) + len(extra_skipped_no_id)
        if total_marked_synced:
            record_synced_events(total_marked_synced)

        remaining = (await db.execute(
            select(func.count(AccessEvent.id)).where(*conds)
        )).scalar() or 0

        return {
            "status": "ok" if not batch_res["failed"] else ("partial" if batch_res["succeeded_ids"] else "error"),
            "synced": len(batch_res["succeeded_ids"]),
            "skipped_no_id": len(skipped_no_id_events) + len(extra_skipped_no_id),
            "failed": len(batch_res["failed"]),
            "pending": remaining,
            "skipped_identity": batch_res.get("skipped_identity", []),
            "error": last_err,
        }


async def get_sync_stats(db: AsyncSession) -> dict[str, Any]:
    global _stats_count_cache
    cfg = await get_or_create_config(db)
    pending_conds = _unsynced_filter(bool(cfg.only_valid_auth))
    err_clause = _error_present_clause()

    # Fast partial-index queries (<1 ms even on 2M+ rows)
    pending_count = (await db.execute(
        select(func.count(AccessEvent.id)).where(*pending_conds)
    )).scalar() or 0
    error_count = (await db.execute(
        select(func.count(AccessEvent.id)).where(*pending_conds, err_clause)
    )).scalar() or 0

    recent_err_rows: list[AccessEvent] = []
    if error_count > 0:
        recent_err_rows = list((await db.execute(
            select(AccessEvent)
            .where(err_clause)
            .order_by(AccessEvent.timestamp.desc(), AccessEvent.id.desc())
            .limit(5)
        )).scalars().all())
    else:
        # Also check if any non-pending row still has an error (e.g. only_valid_auth toggled)
        has_any_err = (await db.execute(
            select(AccessEvent.id).where(err_clause).limit(1)
        )).scalar_one_or_none()
        if has_any_err is not None:
            recent_err_rows = list((await db.execute(
                select(AccessEvent)
                .where(err_clause)
                .order_by(AccessEvent.timestamp.desc(), AccessEvent.id.desc())
                .limit(5)
            )).scalars().all())

    db_key = _session_db_key(db)
    now_mono = time.monotonic()
    cached = _stats_count_cache
    if (
        cached is not None
        and cached.get("db_key") == db_key
        and int(cached.get("total_events", 0)) >= LARGE_TABLE_CACHE_THRESHOLD
    ):
        total_events = int(cached["total_events"])
        synced_count = int(cached["synced_count"])
        if (now_mono - float(cached.get("updated_at", 0.0))) > STATS_COUNT_CACHE_TTL:
            _schedule_stats_count_refresh()
    else:
        total_events, synced_count = await _compute_total_and_synced_counts(db)
        if total_events >= LARGE_TABLE_CACHE_THRESHOLD:
            _stats_count_cache = {
                "db_key": db_key,
                "total_events": total_events,
                "synced_count": synced_count,
                "updated_at": now_mono,
            }

    recent_errors = [
        {
            "id": e.id,
            "event_id": e.event_id,
            "device_name": e.device_name,
            "employee_no": e.employee_no,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "error": e.sql_sync_error,
        }
        for e in recent_err_rows
    ]
    return {
        "enabled": bool(cfg.enabled),
        "total_events": total_events,
        "synced_count": synced_count,
        "pending_count": pending_count,
        "error_count": error_count,
        "last_sync_at": cfg.last_sync_at.isoformat() if cfg.last_sync_at else None,
        "last_sync_error": cfg.last_sync_error,
        "recent_errors": recent_errors,
    }


async def _debounced_background_sync():
    try:
        await asyncio.sleep(0.25)
        from app.services import backup_service
        if backup_service.is_restore_in_progress():
            return
        async with async_session_factory() as db:
            res = await sync_and_commit(db, limit=1000)
            if res.get("synced"):
                logger.info("Realtime SQL Server sync pushed %d event(s)", res["synced"])
    except asyncio.CancelledError:
        pass
    except Exception as e:
        logger.warning("Realtime SQL Server background sync error: %s", e)


def notify_new_events() -> None:
    """Trigger a debounced realtime push to SQL Server without blocking callers."""
    global _pending_notify_task
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if _pending_notify_task is not None and not _pending_notify_task.done():
        return
    _pending_notify_task = loop.create_task(_debounced_background_sync())

import uuid
from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy import delete, select

from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.models.access_event import AccessEvent
from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.third_party_db import ThirdPartyDbConfig
from app.models.user import User
from app.services import (
    alert_stream,
    device_import_service,
    device_service,
    event_service,
    person_service,
    sql_server_service,
)

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _make_user(db, role: str) -> User:
    u = User(
        username=f"t_{role.lower()}_{_uid()}",
        password_hash=hash_password("Passw0rd!"),
        role=role,
        is_active=True,
    )
    db.add(u)
    await db.flush()
    return u


def _bearer(user: User) -> dict:
    return {"Authorization": f"Bearer {create_access_token({'sub': user.username})}"}


# ============================================================================
# 1. AlertStream & Hikvision Push Webhook Parsing + Dedup
# ============================================================================

async def test_alert_stream_parse_multipart_json_xml_and_heartbeats():
    multipart_payload = (
        b"--MIME_boundary\r\n"
        b"Content-Type: application/json\r\n\r\n"
        b'{"eventType":"heartBeat","dateTime":"2026-12-20T08:00:00+07:00"}\r\n'
        b"--MIME_boundary\r\n"
        b"Content-Type: application/json\r\n\r\n"
        b'{"ipAddress":"10.0.0.45","dateTime":"2026-12-20T08:15:30+07:00",'
        b'"eventType":"AccessControllerEvent",'
        b'"AccessControllerEvent":{"majorEventType":5,"subEventType":1,"serialNo":9001,'
        b'"employeeNoString":"00000317","name":"NGUYEN CAO KY","cardNo":"2517359206",'
        b'"doorNo":2,"currentVerifyMode":"card","attendanceStatus":"checkIn"}}\r\n'
        b"--MIME_boundary\r\n"
        b"Content-Type: image/jpeg\r\n\r\n"
        b"\xff\xd8\xff\xe0FAKEJPEG\r\n"
        b"--MIME_boundary--\r\n"
    )
    parsed = alert_stream.parse_hikvision_alert_payload(
        multipart_payload, "multipart/mixed; boundary=MIME_boundary"
    )
    assert len(parsed) == 1
    ev = parsed[0]
    assert ev["serialNo"] == 9001
    assert ev["major"] == 5 and ev["minor"] == 1
    assert ev["employeeNoString"] == "00000317"
    assert ev["cardNo"] == "2517359206"
    assert ev["doorNo"] == 2
    assert ev["attendanceStatus"] == "checkIn"

    xml_alert = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<EventNotificationAlert version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">'
        b'<ipAddress>10.0.0.35</ipAddress>'
        b'<dateTime>2026-12-20T08:20:00+07:00</dateTime>'
        b'<eventType>AccessControllerEvent</eventType>'
        b'<AccessControllerEvent>'
        b'<majorEventType>5</majorEventType><subEventType>75</subEventType>'
        b'<serialNo>9002</serialNo><employeeNoString>00000007</employeeNoString>'
        b'<name>VO VAN HOANG</name><doorNo>1</doorNo><currentVerifyMode>face</currentVerifyMode>'
        b'</AccessControllerEvent></EventNotificationAlert>'
    )
    parsed_xml = alert_stream.parse_hikvision_alert_payload(xml_alert, "application/xml")
    assert len(parsed_xml) == 1
    assert parsed_xml[0]["serialNo"] == 9002
    assert parsed_xml[0]["minor"] == 75
    assert parsed_xml[0]["employeeNoString"] == "00000007"

    xml_hb = b"<EventNotificationAlert><eventType>heartBeat</eventType></EventNotificationAlert>"
    assert alert_stream.parse_hikvision_alert_payload(xml_hb, "application/xml") == []

    chunk1 = multipart_payload[:140]
    chunk2 = multipart_payload[140:]
    frames1, rem1 = alert_stream.extract_stream_frames(chunk1, boundary=b"--MIME_boundary")
    frames2, rem2 = alert_stream.extract_stream_frames(rem1 + chunk2, boundary=b"--MIME_boundary")
    all_items = []
    for body, ct in frames1 + frames2:
        all_items.extend(alert_stream.parse_hikvision_alert_payload(body, ct))
    assert len(all_items) == 1
    assert all_items[0]["serialNo"] == 9001


async def test_hikvision_push_webhook_dedup_and_person_enrichment(db):
    from app.main import app

    host = f"192.168.250.{uuid.uuid4().int % 200 + 10}"
    dev = Device(
        name=f"PushDev-{_uid()}", host=host, port=80, username="admin", password="pw",
        serial=f"SN-PUSH-{_uid()}", door_count=4, is_active=True,
    )
    db.add(dev)
    await db.flush()

    emp_no = f"EMP{_uid()}"
    card_no = f"CARD{_uid()}"
    person = await person_service.create_person(
        db, {"employee_no": emp_no, "full_name": "Tran Van Push"}, card_numbers=[card_no]
    )

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            push_json = {
                "ipAddress": host,
                "dateTime": "2026-12-20T09:10:00+07:00",
                "eventType": "AccessControllerEvent",
                "AccessControllerEvent": {
                    "majorEventType": 5,
                    "subEventType": 1,
                    "serialNo": 7771,
                    "cardNo": card_no,
                    "doorNo": 2,
                    "currentVerifyMode": "card",
                },
            }
            r1 = await client.post(
                "/api/v1/events/hikvision-push",
                headers={"X-Forwarded-For": host},
                json=push_json,
            )
            assert r1.status_code == 200
            assert r1.json()["accepted"] == 1
            assert r1.json()["device"] == dev.name

            r2 = await client.post(
                "/api/v1/events/hikvision-push",
                headers={"X-Forwarded-For": host},
                json=push_json,
            )
            assert r2.status_code == 200
            assert r2.json()["accepted"] == 0 and r2.json()["skipped"] == 1

            poller_inserted = await event_service.ingest_raw_event(db, dev, {
                "serialNo": 7771,
                "time": "2026-12-20T09:10:00+07:00",
                "major": 5,
                "minor": 1,
                "cardNo": card_no,
                "doorNo": 2,
                "currentVerifyMode": "card",
            })
            assert poller_inserted is False

            ev = (await db.execute(
                select(AccessEvent).where(AccessEvent.event_id == f"dev{dev.id}:7771")
            )).scalar_one()
            assert ev.employee_no == emp_no
            assert ev.person_name == "Tran Van Push"
            assert ev.card_no == card_no
            assert ev.event_type == "ACCESS_GRANTED"
            assert ev.sql_synced is False
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
        await person_service.delete_person(db, person.id)
        await db.delete(dev)
        await db.commit()


# ============================================================================
# 2. SQL Server Integration (TestAccessDB.access_events_log defaults, IDENTITY, retry, CSRF)
# ============================================================================

async def test_sql_server_defaults_sql_gen_and_validation(db, monkeypatch):
    monkeypatch.setattr(sql_server_service.settings, "sql_server_default_host", "10.10.0.13")
    monkeypatch.setattr(sql_server_service.settings, "sql_server_default_port", 1433)
    monkeypatch.setattr(sql_server_service.settings, "sql_server_default_database", "TestAccessDB")
    monkeypatch.setattr(sql_server_service.settings, "sql_server_default_username", "svc_sync")
    monkeypatch.setattr(sql_server_service.settings, "sql_server_default_table", "access_events_log")
    await db.execute(delete(ThirdPartyDbConfig))
    await db.flush()
    cfg = await sql_server_service.get_or_create_config(db)
    data = sql_server_service.serialize_config(cfg)
    assert data["enabled"] is False
    assert data["host"] == "10.10.0.13"
    assert data["port"] == 1433
    assert data["database"] == "TestAccessDB"
    assert data["username"] == "svc_sync"
    assert data["table_name"] == "access_events_log"
    assert data["has_password"] is False
    assert "password" not in data

    cm = data["column_mapping"]
    assert cm["employee_no"] == "ID"
    assert cm["event_datetime"] == "datetime"
    assert cm["event_date"] == "date"
    assert cm["event_time"] == "time"
    assert cm["direction"] == "status"
    assert cm["device_name"] == "device"
    assert cm["device_serial"] == "deviceno"
    assert cm["person_name"] == "person_name"
    assert cm["card_no"] == "card"

    fmts = data["format_options"]
    assert fmts["datetime_format"] == "yyyy-MM-ddTHH:mm:ss"
    assert fmts["date_format"] == "yyyy-MM-dd"
    assert fmts["time_format"] == "HH:mm:ss"
    assert fmts["direction_enter"] == ""
    assert fmts["direction_exit"] == ""

    create_sql = sql_server_service.build_create_table_sql("dbo", "access_events_log", cm)
    assert "CREATE TABLE [dbo].[access_events_log]" in create_sql
    assert create_sql.lower().count("[id]") == 1

    ins_no_id, keys_no_id = sql_server_service.build_insert_sql(
        "dbo", "access_events_log", cm, placeholder="?", identity_columns={"ID"}
    )
    assert "[ID]" not in ins_no_id
    assert "[datetime], [date], [time], [status], [device], [deviceno], [person_name], [card]" in ins_no_id
    assert "employee_no" not in keys_no_id

    ins_with_id, keys_with_id = sql_server_service.build_insert_sql(
        "dbo", "access_events_log", cm, placeholder="%s", identity_columns=set()
    )
    assert "[ID]" in ins_with_id
    assert "%s" in ins_with_id
    assert keys_with_id[0] == "employee_no"

    with pytest.raises(ValueError):
        sql_server_service.validate_identifier("access_events_log; DROP TABLE users")
    with pytest.raises(ValueError):
        sql_server_service.normalize_column_mapping({"employee_no": "dup", "card_no": "DUP"})


class FakeSqlCursor:
    def __init__(self, state: dict):
        self.state = state
        self._rows: list[tuple] = []

    def execute(self, sql: str, params=None):
        self.state["executed"].append((sql, params))
        low = sql.lower()
        if "information_schema.columns" in low:
            self._rows = list(self.state["columns_meta"])
        elif "information_schema.tables" in low:
            self._rows = [(1,)]
        elif "select @@version" in low:
            self._rows = [("Microsoft SQL Server 2019",)]
        elif "insert into" in low:
            if self.state.get("fail_insert"):
                raise RuntimeError("Login failed for user 'svc_sync' with PWD=SuperSecretPw123!")
            fail_emp = self.state.get("fail_for_emp")
            if fail_emp and params and fail_emp in params:
                raise RuntimeError(f"Simulated row error for {fail_emp}")
            dup_emp = self.state.get("dup_for_emp")
            if dup_emp and params and dup_emp in params:
                raise RuntimeError(2627, b"Violation of PRIMARY KEY constraint 'PK_access_events_log'.")
            self.state.setdefault("_uncommitted", []).append((sql, params))
            self._rows = []

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class FakeSqlConn:
    def __init__(self, state: dict):
        self.state = state

    def cursor(self):
        return FakeSqlCursor(self.state)

    def commit(self):
        self.state["commits"] += 1
        uncommitted = self.state.pop("_uncommitted", [])
        self.state["inserted"].extend(uncommitted)

    def rollback(self):
        self.state["rollbacks"] += 1
        self.state.pop("_uncommitted", None)

    def close(self):
        pass


async def test_sql_server_sync_identity_skip_enrichment_and_retry(db, monkeypatch):
    await db.execute(delete(AccessEvent))
    await db.execute(delete(ThirdPartyDbConfig))
    await db.flush()
    await sql_server_service.update_config(db, {
        "enabled": True,
        "host": "10.10.0.13",
        "port": 1433,
        "database": "TestAccessDB",
        "username": "svc_sync",
        "password": "SuperSecretPw123!",
        "table_name": "access_events_log",
        "only_valid_auth": True,
    })

    dev = Device(
        name=f"COR1-{_uid()}", host="10.0.0.45", port=80, username="admin", password="pw",
        serial="DS-K2604T-TEST-SN", door_count=4, is_active=True,
    )
    db.add(dev)
    await db.flush()

    emp_no = f"0000{_uid()[:4]}"
    card_no = f"2517{_uid()[:6]}"
    person = await person_service.create_person(
        db, {"employee_no": emp_no, "full_name": "NGUYEN VAN HIK"}, card_numbers=[card_no]
    )

    ev1 = AccessEvent(
        event_id=f"dev{dev.id}:5001", employee_id=0, event_type="ACCESS_GRANTED",
        method="face", timestamp=datetime(2026, 12, 20, 11, 30, 45, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no=emp_no, person_name=None,
        card_no=None, major=5, minor=75, door_no=1, verify_mode="face",
        event_label="Xác thực khuôn mặt thành công", sql_synced=False,
    )
    ev2 = AccessEvent(
        event_id=f"dev{dev.id}:5002", employee_id=0, event_type="ACCESS_DENIED",
        method="card", timestamp=datetime(2026, 12, 20, 11, 31, 0, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no=emp_no, person_name="NGUYEN VAN HIK",
        card_no=card_no, major=5, minor=41, door_no=1, verify_mode="card",
        event_label="Từ chối truy cập", sql_synced=False,
    )
    db.add_all([ev1, ev2])
    await db.flush()

    fake_state = {
        "executed": [],
        "inserted": [],
        "commits": 0,
        "rollbacks": 0,
        "fail_insert": True,
        "columns_meta": [
            ("ID", "int", 1),
            ("datetime", "datetime2", 0),
            ("date", "date", 0),
            ("time", "time", 0),
            ("status", "nvarchar", 0),
            ("device", "nvarchar", 0),
            ("deviceno", "nvarchar", 0),
            ("person_name", "nvarchar", 0),
            ("card", "nvarchar", 0),
        ],
    }
    monkeypatch.setattr(
        sql_server_service,
        "_open_mssql_connection",
        lambda **kwargs: (FakeSqlConn(fake_state), "pyodbc (mock)", "?"),
    )

    res_fail = await sql_server_service.sync_pending_events(db)
    assert res_fail["synced"] == 0 and res_fail["failed"] == 1
    assert "SuperSecretPw123!" not in (res_fail.get("error") or "")
    await db.refresh(ev1)
    assert ev1.sql_synced is False
    assert ev1.sql_sync_error and "SuperSecretPw123!" not in ev1.sql_sync_error

    fake_state["fail_insert"] = False
    res_ok = await sql_server_service.sync_pending_events(db)
    assert res_ok["synced"] == 1 and res_ok["failed"] == 0 and res_ok["pending"] == 0
    assert "ID" in res_ok["skipped_identity"]
    assert len(fake_state["inserted"]) == 1
    sql_used, params = fake_state["inserted"][0]
    assert "[ID]" not in sql_used
    assert "T" in params[0]
    assert params[3] == ""
    assert params[4] == dev.name
    assert params[5] == "DS-K2604T-TEST-SN"
    assert params[6] == "NGUYEN VAN HIK"
    assert params[7] == card_no

    res_again = await sql_server_service.sync_pending_events(db)
    assert res_again["synced"] == 0 and len(fake_state["inserted"]) == 1

    ev3 = AccessEvent(
        event_id=f"dev{dev.id}:5003", employee_id=0, event_type="ACCESS_GRANTED",
        method="card", timestamp=datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no=emp_no, person_name="NGUYEN VAN HIK",
        card_no=card_no, major=5, minor=1, door_no=1, sql_synced=False,
    )
    db.add(ev3)
    await db.flush()
    fake_state["columns_meta"][0] = ("ID", "nvarchar", 0)
    res_non_id = await sql_server_service.sync_pending_events(db)
    assert res_non_id["synced"] == 1
    sql_non_id, params_non_id = fake_state["inserted"][-1]
    assert "[ID]" in sql_non_id
    assert params_non_id[0] == emp_no

    await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
    await person_service.delete_person(db, person.id)
    await db.delete(dev)
    await db.execute(delete(ThirdPartyDbConfig))
    await db.flush()


async def test_sql_server_pymssql_priority_im004_fallback_and_placeholders(monkeypatch):
    import builtins
    import sys
    import types

    # 1. detect_available_drivers prioritizes pymssql when installed
    drivers = sql_server_service.detect_available_drivers()
    assert drivers["pymssql_available"] is True
    assert drivers["recommended_backend"] == "pymssql"

    # 2. _open_mssql_connection(auto) uses pymssql with exact kwargs and %s placeholder
    pymssql_calls: list[dict] = []
    fake_state = {
        "executed": [],
        "inserted": [],
        "commits": 0,
        "rollbacks": 0,
        "fail_insert": False,
        "columns_meta": [
            ("ID", "int", 1),
            ("datetime", "datetime2", 0),
            ("date", "date", 0),
            ("time", "time", 0),
            ("status", "nvarchar", 0),
            ("device", "nvarchar", 0),
            ("deviceno", "nvarchar", 0),
            ("person_name", "nvarchar", 0),
            ("card", "nvarchar", 0),
        ],
    }

    fake_pymssql = types.ModuleType("pymssql")

    def fake_pymssql_connect(**kwargs):
        pymssql_calls.append(kwargs)
        return FakeSqlConn(fake_state)

    fake_pymssql.connect = fake_pymssql_connect
    monkeypatch.setitem(sys.modules, "pymssql", fake_pymssql)

    conn, backend, ph = sql_server_service._open_mssql_connection(
        host="10.10.0.13",
        port=1433,
        database="TestAccessDB",
        username="svc_sync",
        password="Secret!",
        driver_preference="auto",
        encrypt_connection=False,
    )
    assert isinstance(conn, FakeSqlConn)
    assert backend == "pymssql (TDS)"
    assert ph == "%s"
    assert pymssql_calls[-1] == {
        "server": "10.10.0.13",
        "port": 1433,
        "user": "svc_sync",
        "password": "Secret!",
        "database": "TestAccessDB",
        "login_timeout": 8,
        "timeout": 15,
        "charset": "UTF-8",
    }

    # encrypt_connection=True sets encryption='require'
    sql_server_service._open_mssql_connection(
        host="10.10.0.13",
        port=1433,
        database="TestAccessDB",
        username="svc_sync",
        password="Secret!",
        driver_preference="pymssql",
        encrypt_connection=True,
    )
    assert pymssql_calls[-1]["encryption"] == "require"

    # 3. End-to-end test_connection, create_table, and push_batch via pymssql use %s (never ?)
    mapping = dict(sql_server_service.DEFAULT_MAPPING)
    test_res = sql_server_service._test_connection_sync(
        host="10.10.0.13",
        port=1433,
        database="TestAccessDB",
        username="svc_sync",
        password="Secret!",
        schema_name="dbo",
        table_name="access_events_log",
        column_mapping=mapping,
        driver_preference="auto",
        encrypt_connection=False,
    )
    assert test_res["ok"] is True
    assert test_res["backend"] == "pymssql (TDS)"
    assert test_res["table_exists"] is True
    assert test_res["missing_columns"] == []
    assert test_res["identity_columns"] == ["ID"]

    param_queries = [(sql, params) for sql, params in fake_state["executed"] if params is not None]
    assert len(param_queries) == 2
    for sql_q, params_q in param_queries:
        assert "%s" in sql_q
        assert "?" not in sql_q
        assert params_q == ("dbo", "access_events_log")

    ddl = sql_server_service.build_create_table_sql("dbo", "access_events_log", mapping)
    create_res = sql_server_service._create_table_sync(
        host="10.10.0.13",
        port=1433,
        database="TestAccessDB",
        username="svc_sync",
        password="Secret!",
        ddl=ddl,
        driver_preference="auto",
        encrypt_connection=False,
    )
    assert create_res["ok"] is True
    assert create_res["backend"] == "pymssql (TDS)"

    batch_res = sql_server_service._push_batch_sync(
        host="10.10.0.13",
        port=1433,
        database="TestAccessDB",
        username="svc_sync",
        password="Secret!",
        schema_name="dbo",
        table_name="access_events_log",
        column_mapping=mapping,
        driver_preference="auto",
        encrypt_connection=False,
        rows=[(101, {
            "employee_no": "00000007",
            "event_datetime": "2026-12-20T18:30:00",
            "event_date": "2026-12-20",
            "event_time": "18:30:00",
            "direction": "",
            "device_name": "A.COR.1",
            "device_serial": "SN-001",
            "person_name": "NGUYỄN VĂN HÒA",
            "card_no": "2517359206",
        })],
    )
    assert batch_res["ok"] is True
    assert batch_res["backend"] == "pymssql (TDS)"
    assert batch_res["succeeded_ids"] == [101]
    assert batch_res["skipped_identity"] == ["ID"]
    ins_sql, ins_params = fake_state["inserted"][-1]
    assert "[ID]" not in ins_sql
    assert ins_sql.count("%s") == 8
    assert "?" not in ins_sql
    assert ins_params[6] == "NGUYỄN VĂN HÒA"

    # 4. pyodbc IM004 and InterfaceError automatically fall back to pymssql (%s)
    class FakeOdbcError(Exception):
        pass

    class InterfaceError(Exception):
        pass

    fake_pyodbc = types.ModuleType("pyodbc")
    fake_pyodbc.drivers = lambda: ["ODBC Driver 17 for SQL Server"]
    odbc_err_to_raise: list[Exception] = [
        FakeOdbcError(
            "IM004",
            "[IM004] [Microsoft][ODBC Driver Manager] Driver's SQLAllocHandle on SQL_HANDLE_ENV failed (0) (SQLDriverConnect)",
        )
    ]

    def fake_pyodbc_connect(conn_str, timeout=8):
        if odbc_err_to_raise:
            raise odbc_err_to_raise[0]
        return FakeSqlConn(fake_state)

    fake_pyodbc.connect = fake_pyodbc_connect
    monkeypatch.setitem(sys.modules, "pyodbc", fake_pyodbc)

    conn_fb, backend_fb, ph_fb = sql_server_service._open_mssql_connection(
        host="10.10.0.13",
        port=1433,
        database="TestAccessDB",
        username="svc_sync",
        password="Secret!",
        driver_preference="pyodbc",
    )
    assert isinstance(conn_fb, FakeSqlConn)
    assert "fallback" in backend_fb and "pymssql" in backend_fb
    assert ph_fb == "%s"

    odbc_err_to_raise[0] = InterfaceError("IM002", "Data source name not found")
    _, backend_fb2, ph_fb2 = sql_server_service._open_mssql_connection(
        host="10.10.0.13",
        port=1433,
        database="TestAccessDB",
        username="svc_sync",
        password="Secret!",
        driver_preference="pyodbc",
    )
    assert "pymssql" in backend_fb2 and ph_fb2 == "%s"

    # Genuine SQL auth error from pyodbc (28000) is NOT masked by fallback
    odbc_err_to_raise[0] = FakeOdbcError("28000", "Login failed for user 'svc_sync'")
    with pytest.raises(FakeOdbcError, match="Login failed"):
        sql_server_service._open_mssql_connection(
            host="10.10.0.13",
            port=1433,
            database="TestAccessDB",
            username="svc_sync",
            password="Secret!",
            driver_preference="pyodbc",
        )

    # 5. When pymssql fails to import, auto mode falls back cleanly to pyodbc (?)
    odbc_err_to_raise.clear()
    real_import = builtins.__import__

    def block_pymssql(name, *args, **kwargs):
        if name == "pymssql":
            raise ImportError("No module named 'pymssql'")
        return real_import(name, *args, **kwargs)

    monkeypatch.delitem(sys.modules, "pymssql", raising=False)
    monkeypatch.setattr(builtins, "__import__", block_pymssql)
    conn_odbc, backend_odbc, ph_odbc = sql_server_service._open_mssql_connection(
        host="10.10.0.13",
        port=1433,
        database="TestAccessDB",
        username="svc_sync",
        password="Secret!",
        driver_preference="auto",
    )
    assert isinstance(conn_odbc, FakeSqlConn)
    assert backend_odbc == "pyodbc (ODBC Driver 17 for SQL Server)"
    assert ph_odbc == "?"

    # 6. _sanitize_error decodes pymssql bytes tuples and masks secrets
    sanitized = sql_server_service._sanitize_error(
        RuntimeError(18456, b"Login failed for user 'svc_sync' PWD=TopSecret99!"),
        password="TopSecret99!",
    )
    assert "18456" in sanitized
    assert "Login failed" in sanitized
    assert "TopSecret99!" not in sanitized


async def test_sql_server_api_admin_csrf_and_password_masking(db):
    from app.main import app

    admin = await _make_user(db, "ADMIN")
    hr = await _make_user(db, "HR")

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r = await client.put("/api/v1/sql-server/config", headers=_bearer(hr), json={"host": "1.2.3.4"})
            assert r.status_code == 403

            admin_token = create_access_token({"sub": admin.username})
            csrf_val = "test-csrf-token-12345"
            client.cookies.set("access_token", admin_token)
            client.cookies.set("csrf_token", csrf_val)
            r_no_csrf = await client.put(
                "/api/v1/sql-server/config",
                json={"host": "10.10.0.13", "password": "MySecretPassword!"},
            )
            assert r_no_csrf.status_code == 403

            r_ok = await client.put(
                "/api/v1/sql-server/config",
                headers={"X-CSRF-Token": csrf_val},
                json={"host": "10.10.0.13", "database": "TestAccessDB", "username": "svc_sync", "password": "MySecretPassword!"},
            )
            assert r_ok.status_code == 200
            assert "MySecretPassword!" not in r_ok.text
            assert r_ok.json()["config"]["has_password"] is True

            r_page = await client.get("/sql-server")
            assert r_page.status_code == 200
            assert "Apply to Database" in r_page.text

            r_cfg = await client.get("/api/v1/sql-server/config")
            assert r_cfg.status_code == 200
            assert r_cfg.json()["drivers"]["recommended_backend"] == "pymssql"

            r_prev_auto = await client.post(
                "/api/v1/sql-server/preview-sql",
                headers={"X-CSRF-Token": csrf_val},
                json={"schema_name": "dbo", "table_name": "access_events_log", "column_mapping": sql_server_service.DEFAULT_MAPPING},
            )
            assert r_prev_auto.status_code == 200
            assert "%s" in r_prev_auto.json()["insert_sql"]
            assert "?" not in r_prev_auto.json()["insert_sql"]

            r_prev_odbc = await client.post(
                "/api/v1/sql-server/preview-sql",
                headers={"X-CSRF-Token": csrf_val},
                json={
                    "schema_name": "dbo",
                    "table_name": "access_events_log",
                    "column_mapping": sql_server_service.DEFAULT_MAPPING,
                    "driver_preference": "pyodbc",
                },
            )
            assert r_prev_odbc.status_code == 200
            assert "?" in r_prev_odbc.json()["insert_sql"]
            assert "%s" not in r_prev_odbc.json()["insert_sql"]

            logs = (await db.execute(
                select(AuditLog).where(AuditLog.actor == admin.username, AuditLog.action == "SQL_SERVER_CONFIG_UPDATE")
            )).scalars().all()
            assert len(logs) >= 1
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AuditLog).where(AuditLog.actor == admin.username))
        await db.execute(delete(ThirdPartyDbConfig))
        await db.execute(delete(User).where(User.id.in_([admin.id, hr.id])))
        await db.commit()


async def test_sql_server_skips_missing_id_deduplicates_and_batches(db, monkeypatch):
    if sql_server_service._pending_notify_task and not sql_server_service._pending_notify_task.done():
        sql_server_service._pending_notify_task.cancel()
        sql_server_service._pending_notify_task = None
    await db.execute(delete(AccessEvent))
    await db.execute(delete(ThirdPartyDbConfig))
    await db.flush()
    await sql_server_service.update_config(db, {
        "enabled": True,
        "host": "10.10.0.13",
        "port": 1433,
        "database": "TestAccessDB",
        "username": "svc_sync",
        "password": "SecretPassword!",
        "table_name": "access_events_log",
        "only_valid_auth": True,
    })

    dev = Device(
        name=f"A.QC.2-{_uid()}", host="10.0.0.32", port=80, username="admin", password="pw",
        serial="DS-K2604T-QC2-SN", door_count=4, is_active=True,
    )
    db.add(dev)
    await db.flush()

    emp_card = f"0000{_uid()[:4]}"
    card_no = f"2518{_uid()[:6]}"
    person = await person_service.create_person(
        db, {"employee_no": emp_card, "full_name": "TRAN VAN CARD"}, card_numbers=[card_no]
    )

    # 4 events WITHOUT valid employee_no (None, "", whitespace, "--") and no resolvable card
    ev_null = AccessEvent(
        event_id=f"dev{dev.id}:n1", employee_id=0, event_type="ACCESS_GRANTED",
        timestamp=datetime(2023, 10, 17, 2, 39, 59, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no=None, card_no=None,
        sql_synced=False, sql_sync_error="(515) Cannot insert the value NULL into column 'ID'",
    )
    ev_blank = AccessEvent(
        event_id=f"dev{dev.id}:n2", employee_id=0, event_type="ACCESS_GRANTED",
        timestamp=datetime(2023, 10, 17, 2, 40, 0, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no="   ", card_no=None,
        sql_synced=False,
    )
    ev_dash = AccessEvent(
        event_id=f"dev{dev.id}:n3", employee_id=0, event_type="ACCESS_GRANTED",
        timestamp=datetime(2023, 10, 17, 2, 40, 1, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no="--", card_no="",
        sql_synced=False,
    )
    # 1 event missing employee_no BUT resolvable via card_no -> must be enriched and synced
    ev_card = AccessEvent(
        event_id=f"dev{dev.id}:c1", employee_id=0, event_type="ACCESS_GRANTED",
        timestamp=datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc),
        device_id=dev.id, device_name="", employee_no=None, card_no=card_no,
        sql_synced=False,
    )
    # 1 event that hits SQL Server PK duplicate (2627) -> treated as synced cleanly
    emp_dup = f"0009{_uid()[:4]}"
    ev_dup = AccessEvent(
        event_id=f"dev{dev.id}:d1", employee_id=0, event_type="ACCESS_GRANTED",
        timestamp=datetime(2026, 12, 20, 10, 1, 0, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no=emp_dup, person_name=None,
        card_no=None, sql_synced=False,
    )
    db.add_all([ev_null, ev_blank, ev_dash, ev_card, ev_dup])
    await db.flush()

    fake_state = {
        "executed": [],
        "inserted": [],
        "commits": 0,
        "rollbacks": 0,
        "fail_insert": False,
        "dup_for_emp": emp_dup,
        "columns_meta": [
            ("ID", "varchar", 0, "NO"),
            ("datetime", "datetime", 0, "NO"),
            ("date", "date", 0, "YES"),
            ("time", "time", 0, "YES"),
            ("device", "varchar", 0, "NO"),
            ("status", "varchar", 0, "YES"),
            ("deviceno", "varchar", 0, "YES"),
            ("card", "varchar", 0, "YES"),
            ("person_name", "varchar", 0, "YES"),
        ],
    }
    open_calls = {"count": 0}

    def fake_open(**kwargs):
        open_calls["count"] += 1
        return (FakeSqlConn(fake_state), "pymssql (TDS)", "%s")

    monkeypatch.setattr(sql_server_service, "_open_mssql_connection", fake_open)

    res = await sql_server_service.sync_pending_events(db)
    assert res["skipped_no_id"] == 3
    assert res["synced"] == 2
    assert res["failed"] == 0
    assert res["pending"] == 0
    assert open_calls["count"] == 1

    # Only ev_card actually succeeded in FakeSqlCursor's inserted list (ev_dup hit 2627 and was treated as synced)
    assert len(fake_state["inserted"]) == 1
    ins_sql, ins_params = fake_state["inserted"][0]
    assert ins_sql.startswith("IF NOT EXISTS (SELECT 1 FROM [dbo].[access_events_log] WHERE [ID] = %s AND [datetime] = %s) INSERT INTO [dbo].[access_events_log]")
    assert ins_params[0] == emp_card
    assert ins_params[2] == emp_card
    # None values for string/NOT NULL columns are coerced to "" (never NULL)
    assert None not in ins_params

    for skipped_ev in (ev_null, ev_blank, ev_dash):
        await db.refresh(skipped_ev)
        assert skipped_ev.sql_synced is True
        assert skipped_ev.sql_sync_error is None

    stats = await sql_server_service.get_sync_stats(db)
    assert stats["error_count"] == 0
    assert stats["pending_count"] == 0

    # If a batch contains ONLY null-ID events, SQL Server connection is not even opened
    ev_only_null = AccessEvent(
        event_id=f"dev{dev.id}:n4", employee_id=0, event_type="ACCESS_GRANTED",
        timestamp=datetime(2023, 10, 17, 3, 0, 0, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no=None, sql_synced=False,
    )
    db.add(ev_only_null)
    await db.flush()
    res_only_null = await sql_server_service.sync_pending_events(db)
    assert res_only_null["skipped_no_id"] == 1
    assert res_only_null["synced"] == 0
    assert res_only_null["failed"] == 0
    assert open_calls["count"] == 1  # No new SQL Server connection opened!

    # Chunked commit test: 55 valid rows -> only 2 commits (50 + 5) on 1 connection
    fake_state["inserted"].clear()
    fake_state["commits"] = 0
    fake_state["dup_for_emp"] = None
    batch_events = [
        AccessEvent(
            event_id=f"dev{dev.id}:b{i}", employee_id=0, event_type="ACCESS_GRANTED",
            timestamp=datetime(2026, 12, 20, 11, 0, i % 60, tzinfo=timezone.utc),
            device_id=dev.id, device_name=dev.name, employee_no=f"0001{i:04d}",
            sql_synced=False,
        )
        for i in range(55)
    ]
    db.add_all(batch_events)
    await db.flush()
    res_chunk = await sql_server_service.sync_pending_events(db, limit=100)
    assert res_chunk["synced"] == 55
    assert res_chunk["failed"] == 0
    assert fake_state["commits"] == 2

    await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
    await person_service.delete_person(db, person.id)
    await db.delete(dev)
    await db.execute(delete(ThirdPartyDbConfig))
    await db.flush()


async def test_sql_server_ui_only_access_events_log_and_dynamic_device_count(db):
    from app.main import app

    admin = await _make_user(db, "ADMIN")
    devs = [
        Device(name=f"A.UI.{i}-{_uid()}", host=f"192.0.2.{10 + i}", port=80, username="admin", password="pw", is_active=True)
        for i in range(3)
    ]
    db.add_all(devs)
    await db.flush()
    expected_active = (await db.execute(select(Device).where(Device.is_active.is_(True)))).scalars().all()

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            token = create_access_token({"sub": admin.username})
            client.cookies.set("access_token", token)

            r_cfg = await client.get("/api/v1/sql-server/config")
            assert r_cfg.status_code == 200
            cfg_json = r_cfg.json()
            field_keys = [f["key"] for f in cfg_json["fields"]]
            assert field_keys == [
                "employee_no", "event_datetime", "event_date", "event_time",
                "direction", "device_name", "device_serial", "person_name", "card_no",
            ]
            assert list(cfg_json["presets"].keys()) == ["ivms_standard"]

            r_page = await client.get("/sql-server")
            assert r_page.status_code == 200
            html = r_page.text
            assert "Apply to Database" in html
            assert "iVMS TimeAttendance" not in html
            assert "Đầy đủ + Phòng ban" not in html
            assert "12 máy" not in html
            assert "12 luồng" not in html
            assert f">{len(expected_active)}</span> máy AC" in html
            assert f"Chi tiết <span class=\"js-device-count\">{len(expected_active)}</span> luồng thiết bị" in html
    finally:
        app.dependency_overrides.pop(get_db, None)
        for d in devs:
            await db.delete(d)
        await db.execute(delete(ThirdPartyDbConfig))
        await db.execute(delete(User).where(User.id == admin.id))
        await db.commit()


async def test_alert_stream_deploy_exceed_max_and_unsupported(monkeypatch):
    import asyncio
    from app.services.alert_stream import AlertStreamManager, _parse_alert_error_body

    xml_deploy = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<ResponseStatus version="1.0" xmlns="http://www.std-cgi.org/ver20/XMLSchema">'
        b'<statusCode>6</statusCode><statusString>Invalid Content</statusString>'
        b'<subStatusCode>deployExceedMax</subStatusCode></ResponseStatus>'
    )
    assert _parse_alert_error_body(xml_deploy) == ("deployExceedMax", "Invalid Content")

    xml_notsup = b'<ResponseStatus><statusCode>4</statusCode><statusString>Invalid Operation</statusString><subStatusCode>notSupport</subStatusCode></ResponseStatus>'
    assert _parse_alert_error_body(xml_notsup) == ("notSupport", "Invalid Operation")

    class FakeResp:
        def __init__(self, status_code: int, body: bytes):
            self.status_code = status_code
            self._body = body
            self.headers = {}

        async def aread(self) -> bytes:
            return self._body

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    def make_fake_client(status_code: int, body: bytes, stop_ev: asyncio.Event | None = None):
        class FakeClient:
            def __init__(self, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            def stream(self, method: str, url: str, auth=None):
                if stop_ev is not None:
                    stop_ev.set()
                return FakeResp(status_code, body)

        return FakeClient

    mgr = AlertStreamManager()
    dev_busy = {"id": 21, "name": "A.MF2.F1.3", "host": "10.0.0.23", "port": 80, "username": "admin", "password": "pw", "use_https": False}
    stop_busy = asyncio.Event()
    monkeypatch.setattr(alert_stream.httpx, "AsyncClient", make_fake_client(400, xml_deploy, stop_busy))
    await mgr._stream_device(dev_busy, stop_busy)
    # _stream_device sets state="stopped" after loop exit when stop_event is set; check last_error & sub_status_code
    st_busy = mgr._status[21]
    assert st_busy["sub_status_code"] == "deployExceedMax"
    assert "deployExceedMax" in (st_busy["last_error"] or "")

    # Test unsupported (404/notSupport) exits immediately without setting stop_event
    dev_unsup = {"id": 99, "name": "OLD.DEV", "host": "10.0.0.99", "port": 80, "username": "admin", "password": "pw", "use_https": False}
    stop_unsup = asyncio.Event()
    monkeypatch.setattr(alert_stream.httpx, "AsyncClient", make_fake_client(400, xml_notsup, None))
    await mgr._stream_device(dev_unsup, stop_unsup)
    assert mgr._status[99]["state"] == "unsupported"
    mgr._status[21]["state"] = "slot_busy"
    summary = mgr.get_status()
    assert summary["total_streams"] == 2
    assert summary["supported_streams"] == 1
    assert summary["slot_busy_streams"] == 1
    assert summary["unsupported_streams"] == 1


# ============================================================================
# 3. Direct Import from Devices (Read-Only ISAPI -> Web DB Only)
# ============================================================================

async def test_import_from_devices_readonly_preview_commit_and_permissions(db, monkeypatch):
    from app.main import app

    admin = await _make_user(db, "ADMIN")
    hr = await _make_user(db, "HR")
    dev1 = Device(name=f"A.COR.T1-{_uid()}", host="192.0.2.101", port=80, username="admin", password="pw", door_count=4, is_active=True)
    dev2 = Device(name=f"A.CT.T2-{_uid()}", host="192.0.2.102", port=80, username="admin", password="pw", door_count=1, is_active=True)
    dev_ta = Device(name=f"A.CC.T3-{_uid()}", host="192.0.2.103", port=80, username="admin", password="pw", door_count=0, is_active=True)
    db.add_all([dev1, dev2, dev_ta])
    await db.flush()

    write_calls: list[str] = []

    class ReadOnlyFakeAdapter:
        def __init__(self, d: Device):
            self.d = d

        async def fetch_persons(self):
            if self.d.id == dev1.id:
                return [
                    {"employeeNo": "RB001", "name": "User One", "doorRight": "2,3",
                     "RightPlan": [{"doorNo": 2, "planTemplateNo": "1"}, {"doorNo": 3, "planTemplateNo": "1"}]},
                    {"employeeNo": "RB002", "name": "User Two", "doorRight": "2,3",
                     "RightPlan": [{"doorNo": 2, "planTemplateNo": "1"}, {"doorNo": 3, "planTemplateNo": "1"}]},
                    {"employeeNo": "RB003", "name": "User Three", "doorRight": "1,4"},
                ]
            if self.d.id == dev2.id:
                return [
                    {"employeeNo": "RB001", "name": "User One", "doorRight": "1"},
                    {"employeeNo": "RB002", "name": "User Two", "doorRight": "1"},
                ]
            return [{"employeeNo": "RB001", "name": "User One", "doorRight": "1"}]

        async def fetch_cards(self):
            if self.d.id == dev1.id:
                return [{"employeeNo": "RB001", "cardNo": "RB-CARD-1"}]
            return []

        async def create_person(self, *args, **kwargs):
            write_calls.append("create_person")
            return False

        async def update_person(self, *args, **kwargs):
            write_calls.append("update_person")
            return False

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: ReadOnlyFakeAdapter(d))

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    created_group_names: list[str] = []
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Removed iVMS file import routes must return 404
            r_gone = await client.post("/api/v1/ivms-import/scan-path", headers=_bearer(admin), json={"path": "x"})
            assert r_gone.status_code == 404

            # HR forbidden on device import
            r_hr = await client.post(
                "/api/v1/access-groups/import-from-devices/preview",
                headers=_bearer(hr),
                json={"device_ids": [dev1.id]},
            )
            assert r_hr.status_code == 403

            # Cookie-auth ADMIN without CSRF -> 403
            admin_token = create_access_token({"sub": admin.username})
            csrf_val = "csrf-dev-import-777"
            client.cookies.set("access_token", admin_token)
            client.cookies.set("csrf_token", csrf_val)
            r_nocsrf = await client.post(
                "/api/v1/access-groups/import-from-devices/preview",
                json={"device_ids": [dev1.id]},
            )
            assert r_nocsrf.status_code == 403

            # Preview with valid CSRF -> 200
            r_prev = await client.post(
                "/api/v1/access-groups/import-from-devices/preview",
                headers={"X-CSRF-Token": csrf_val},
                json={"device_ids": [dev1.id, dev2.id, dev_ta.id], "include_ta_devices": False},
            )
            assert r_prev.status_code == 200
            prev_data = r_prev.json()
            groups = prev_data["preview"]["access_groups"]
            assert len(groups) == 2
            assert groups[0]["member_employee_nos"] == ["RB001", "RB002"]
            assert len(groups[0]["doors"]) == 3
            assert groups[1]["member_employee_nos"] == ["RB003"]
            assert len(groups[1]["doors"]) == 2
            created_group_names = [g["name"] for g in groups]

            # Default commit imports ONLY Persons + Cards (import_groups defaults to False)
            r_commit_default = await client.post(
                "/api/v1/access-groups/import-from-devices/commit",
                headers={"X-CSRF-Token": csrf_val},
                json=prev_data["preview"],
            )
            assert r_commit_default.status_code == 200
            cres_def = r_commit_default.json()
            assert cres_def["persons_created"] == 3
            assert cres_def["cards_added"] == 1
            assert cres_def["groups_created"] == 0
            assert write_calls == []

            # Explicit import_groups=True opts in to creating device-derived Access Groups
            r_commit = await client.post(
                "/api/v1/access-groups/import-from-devices/commit",
                headers={"X-CSRF-Token": csrf_val},
                json={**prev_data["preview"], "import_groups": True},
            )
            assert r_commit.status_code == 200
            cres = r_commit.json()
            assert cres["groups_created"] == 2
            assert write_calls == []

            # UI /access-groups has clean "Import từ thiết bị" and NO iVMS file import
            r_page = await client.get("/access-groups")
            assert r_page.status_code == 200
            assert "deviceImportPanel" in r_page.text
            assert "ivmsImportPanel" not in r_page.text
            assert "DESetup" not in r_page.text
    finally:
        app.dependency_overrides.pop(get_db, None)
        for gname in created_group_names:
            row = (await db.execute(select(AccessGroup).where(AccessGroup.name == gname))).scalar_one_or_none()
            if row:
                await db.execute(delete(AccessGroupDoor).where(AccessGroupDoor.access_group_id == row.id))
                await db.execute(delete(AccessGroupMember).where(AccessGroupMember.access_group_id == row.id))
                await db.delete(row)
        for eno in ("RB001", "RB002", "RB003"):
            p = await person_service.get_by_employee_no(db, eno)
            if p:
                await person_service.delete_person(db, p.id)
        await db.execute(delete(AuditLog).where(AuditLog.actor == admin.username))
        await db.execute(delete(User).where(User.id.in_([admin.id, hr.id])))
        for d in (dev1, dev2, dev_ta):
            await db.delete(d)
        await db.commit()


async def test_match_persons_to_existing_groups_single_multidoor_partial_and_idempotent(db, monkeypatch):
    from app.main import app

    # 1. Pure matching helper: single-door, multi-door superset, partial overlap, 0-door group, planTemplateNo=0
    doors_parsed, _ = device_import_service.parse_user_door_rights(
        {
            "doorRight": "1,2",
            "RightPlan": [
                {"doorNo": 1, "planTemplateNo": "1"},
                {"doorNo": 2, "planTemplateNo": "1"},
                {"doorNo": 3, "planTemplateNo": "0"},
            ],
        },
        max_doors=4,
    )
    assert doors_parsed == [1, 2]

    match_res = device_import_service.match_persons_to_existing_groups(
        emp_rights={
            "P_FULL": {(10, 1), (10, 2), (10, 3), (20, 1)},
            "P_PARTIAL": {(10, 1), (10, 2), (10, 3)},  # missing (20, 1) for multi-door group
            "P_SINGLE": {(10, 1)},
        },
        existing_groups=[
            {"group_id": 1, "group_name": "G_Single", "doors": {(10, 1)}},
            {"group_id": 2, "group_name": "G_Multi", "doors": {(10, 2), (10, 3), (20, 1)}},
            {"group_id": 3, "group_name": "G_Empty", "doors": set()},
        ],
        device_name_map={10: "A.DEV1", 20: "A.DEV2"},
    )
    by_gid = {a["group_id"]: a for a in match_res["assignments"]}
    assert set(by_gid.keys()) == {1, 2}
    assert by_gid[1]["matched_employee_nos"] == ["P_FULL", "P_PARTIAL", "P_SINGLE"]
    assert by_gid[2]["matched_employee_nos"] == ["P_FULL"]
    assert by_gid[2]["partial_count"] == 1
    assert match_res["partial_matches"]["total_pairs"] == 1
    assert match_res["partial_matches"]["groups_affected"] == 1
    assert match_res["partial_matches"]["by_group"][0]["samples"][0]["employee_no"] == "P_PARTIAL"
    assert match_res["partial_matches"]["by_group"][0]["samples"][0]["missing_doors"] == ["A.DEV2:C1"]

    # 2. End-to-end API + DB test: preview -> commit -> idempotent 1-click sync (zero junk groups, zero device writes)
    admin = await _make_user(db, "ADMIN")
    hr = await _make_user(db, "HR")
    dev1 = Device(name=f"A.M1-{_uid()}", host="192.0.2.201", port=80, username="admin", password="pw", door_count=4, is_active=True)
    dev2 = Device(name=f"A.M2-{_uid()}", host="192.0.2.202", port=80, username="admin", password="pw", door_count=4, is_active=True)
    dev_ta = Device(name=f"A.TA-{_uid()}", host="192.0.2.203", port=80, username="admin", password="pw", door_count=0, is_active=True)
    db.add_all([dev1, dev2, dev_ta])
    await db.flush()

    g_single = AccessGroup(name=f"Single-{_uid()}", is_active=True, plan_template_no="1")
    g_multi = AccessGroup(name=f"Multi-{_uid()}", is_active=True, plan_template_no="1")
    g_empty = AccessGroup(name=f"Empty-{_uid()}", is_active=True, plan_template_no="1")
    db.add_all([g_single, g_multi, g_empty])
    await db.flush()
    db.add_all([
        AccessGroupDoor(access_group_id=g_single.id, device_id=dev1.id, door_no=1),
        AccessGroupDoor(access_group_id=g_multi.id, device_id=dev1.id, door_no=2),
        AccessGroupDoor(access_group_id=g_multi.id, device_id=dev1.id, door_no=3),
        AccessGroupDoor(access_group_id=g_multi.id, device_id=dev2.id, door_no=1),
    ])
    await db.flush()

    e_full = f"MF{_uid()}"
    e_partial = f"MP{_uid()}"
    e_ta = f"MT{_uid()}"
    ta_card = f"TC{_uid()}"
    write_calls: list[str] = []

    class ReadOnlyMatchAdapter:
        def __init__(self, d: Device):
            self.d = d
            self.auth_failed = False
            self.last_error = None

        async def fetch_persons(self):
            if self.d.id == dev1.id:
                return [
                    {"employeeNo": e_full, "name": "Full Match User", "doorRight": "1,2,3",
                     "RightPlan": [{"doorNo": 1, "planTemplateNo": "1"}, {"doorNo": 2, "planTemplateNo": "1"}, {"doorNo": 3, "planTemplateNo": "1"}]},
                    {"employeeNo": e_partial, "name": "Partial Match User", "doorRight": "1,2,3"},
                ]
            if self.d.id == dev2.id:
                return [
                    {"employeeNo": e_full, "name": "Full Match User", "doorRight": "1,4"},
                ]
            return [
                {"employeeNo": e_ta, "name": "TA Only User", "doorRight": "1"},
            ]

        async def fetch_cards(self):
            if self.d.id == dev_ta.id:
                return [{"employeeNo": e_ta, "cardNo": ta_card}]
            return []

        async def create_person(self, *args, **kwargs):
            write_calls.append("create_person")
            return False

        async def update_person(self, *args, **kwargs):
            write_calls.append("update_person")
            return False

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: ReadOnlyMatchAdapter(d))

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        before_group_count = len((await db.execute(select(AccessGroup))).scalars().all())
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # HR forbidden & cookie without CSRF forbidden on /sync-members-from-devices
            r_hr = await client.post(
                "/api/v1/access-groups/sync-members-from-devices",
                headers=_bearer(hr),
                json={"device_ids": [dev1.id, dev2.id, dev_ta.id]},
            )
            assert r_hr.status_code == 403

            admin_token = create_access_token({"sub": admin.username})
            csrf_val = f"csrf-sync-{_uid()}"
            client.cookies.set("access_token", admin_token)
            client.cookies.set("csrf_token", csrf_val)

            r_nocsrf = await client.post(
                "/api/v1/access-groups/sync-members-from-devices",
                json={"device_ids": [dev1.id, dev2.id, dev_ta.id]},
            )
            assert r_nocsrf.status_code == 403

            # Preview includes existing_group_assignments + partial_matches
            r_prev = await client.post(
                "/api/v1/access-groups/import-from-devices/preview",
                headers={"X-CSRF-Token": csrf_val},
                json={"device_ids": [dev1.id, dev2.id, dev_ta.id], "include_ta_devices": False},
            )
            assert r_prev.status_code == 200
            pdata = r_prev.json()
            assert pdata["summary"]["existing_groups_matched"] == 2
            assert pdata["summary"]["member_assignments_total"] == 3
            assert pdata["summary"]["member_assignments_new"] == 3
            assert pdata["summary"]["partial_matches_count"] == 1

            # Default commit assigns members into existing groups WITHOUT creating any new junk groups
            r_commit = await client.post(
                "/api/v1/access-groups/import-from-devices/commit",
                headers={"X-CSRF-Token": csrf_val},
                json=pdata["preview"],
            )
            assert r_commit.status_code == 200
            cdata = r_commit.json()
            assert cdata["persons_created"] == 3
            assert cdata["cards_added"] == 1
            assert cdata["members_assigned"] == 3
            assert cdata["existing_groups_touched"] == 2
            assert cdata["groups_created"] == 0
            assert write_calls == []

            # Verify exact DB state: no extra AccessGroup created, partial user NOT in g_multi
            after_group_count = len((await db.execute(select(AccessGroup))).scalars().all())
            assert after_group_count == before_group_count

            p_full = await person_service.get_by_employee_no(db, e_full)
            p_partial = await person_service.get_by_employee_no(db, e_partial)
            p_ta = await person_service.get_by_employee_no(db, e_ta)
            assert p_full and p_partial and p_ta

            m_single = set((await db.execute(
                select(AccessGroupMember.person_id).where(AccessGroupMember.access_group_id == g_single.id)
            )).scalars().all())
            m_multi = set((await db.execute(
                select(AccessGroupMember.person_id).where(AccessGroupMember.access_group_id == g_multi.id)
            )).scalars().all())
            m_empty = set((await db.execute(
                select(AccessGroupMember.person_id).where(AccessGroupMember.access_group_id == g_empty.id)
            )).scalars().all())
            assert m_single == {p_full.id, p_partial.id}
            assert m_multi == {p_full.id}
            assert m_empty == set()

            # 1-click /sync-members-from-devices is idempotent (0 new duplicates, 3 already present)
            r_sync = await client.post(
                "/api/v1/access-groups/sync-members-from-devices",
                headers={"X-CSRF-Token": csrf_val},
                json={"device_ids": [dev1.id, dev2.id, dev_ta.id], "include_ta_devices": False},
            )
            assert r_sync.status_code == 200
            sdata = r_sync.json()
            assert sdata["ok"] is True
            assert sdata["members_assigned"] == 0
            assert sdata["members_already_present"] == 3
            assert sdata["groups_created"] == 0
            assert write_calls == []

            # UI /access-groups renders existing-group assignment controls
            r_ui = await client.get("/access-groups")
            assert r_ui.status_code == 200
            assert "optAssignExisting" in r_ui.text
            assert "btnSyncMembers" in r_ui.text

            logs = (await db.execute(
                select(AuditLog).where(AuditLog.actor == admin.username, AuditLog.action == "ACCESS_GROUPS_SYNC_MEMBERS")
            )).scalars().all()
            assert len(logs) == 1
    finally:
        app.dependency_overrides.pop(get_db, None)
        for g in (g_single, g_multi, g_empty):
            await db.execute(delete(AccessGroupDoor).where(AccessGroupDoor.access_group_id == g.id))
            await db.execute(delete(AccessGroupMember).where(AccessGroupMember.access_group_id == g.id))
            await db.delete(g)
        for eno in (e_full, e_partial, e_ta):
            p = await person_service.get_by_employee_no(db, eno)
            if p:
                await person_service.delete_person(db, p.id)
        await db.execute(delete(AuditLog).where(AuditLog.actor == admin.username))
        await db.execute(delete(User).where(User.id.in_([admin.id, hr.id])))
        for d in (dev1, dev2, dev_ta):
            await db.delete(d)
        await db.commit()


# ============================================================================
# 4. Partial Indexes, /sql-server/status Speed & Caching, Fast-Poll 5s & Graceful Stop
# ============================================================================

async def test_sql_server_partial_indexes_driver_cache_and_fast_status(db, monkeypatch):
    import sys
    import time
    import types
    from sqlalchemy import text as sa_text
    from app.main import _ensure_indexes, app

    # 1. Ensure partial/covering indexes are created idempotently and used by SQLite query planner
    conn = await db.connection()
    await conn.run_sync(_ensure_indexes)
    await conn.run_sync(_ensure_indexes)  # Idempotent second call

    idx_rows = (await db.execute(sa_text(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='access_events'"
    ))).fetchall()
    idx_names = {r[0] for r in idx_rows}
    assert "ix_access_events_sql_pending" in idx_names
    assert "ix_access_events_sql_errors" in idx_names
    assert "ix_access_events_device_time" in idx_names
    assert "ix_access_events_device_timestamp" in idx_names

    plan_pending = (await db.execute(sa_text(
        "EXPLAIN QUERY PLAN SELECT count(id) FROM access_events "
        "WHERE sql_synced = 0 AND event_type = 'ACCESS_GRANTED'"
    ))).fetchall()
    plan_pending_txt = " ".join(str(r[-1]) for r in plan_pending)
    assert "ix_access_events_sql_pending" in plan_pending_txt

    plan_errors = (await db.execute(sa_text(
        "EXPLAIN QUERY PLAN SELECT count(id) FROM access_events "
        "WHERE sql_sync_error IS NOT NULL AND sql_sync_error != ''"
    ))).fetchall()
    plan_errors_txt = " ".join(str(r[-1]) for r in plan_errors)
    assert "ix_access_events_sql_errors" in plan_errors_txt

    # 2. detect_available_drivers() caches pyodbc.drivers() in RAM (only 1 call across repeated requests)
    driver_scan_calls = {"count": 0}
    fake_pyodbc = types.ModuleType("pyodbc")

    def counting_drivers():
        driver_scan_calls["count"] += 1
        return ["ODBC Driver 17 for SQL Server"]

    fake_pyodbc.drivers = counting_drivers
    monkeypatch.setitem(sys.modules, "pyodbc", fake_pyodbc)
    sql_server_service.reset_drivers_cache()
    try:
        for _ in range(5):
            info = sql_server_service.detect_available_drivers()
            assert info["preferred_odbc_driver"] == "ODBC Driver 17 for SQL Server"
        assert driver_scan_calls["count"] == 1
    finally:
        sql_server_service.reset_drivers_cache()

    # 3. /api/v1/sql-server/status returns accurate counts quickly
    sql_server_service.invalidate_stats_cache()
    admin = await _make_user(db, "ADMIN")
    dev = Device(
        name=f"A.FAST-{_uid()}", host="192.0.2.55", port=80,
        username="admin", password="pw", door_count=4, is_active=True,
    )
    db.add(dev)
    await db.flush()
    ev_synced = AccessEvent(
        event_id=f"dev{dev.id}:s1", employee_id=0, event_type="ACCESS_GRANTED",
        timestamp=datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no="0001", sql_synced=True,
    )
    ev_pending = AccessEvent(
        event_id=f"dev{dev.id}:p1", employee_id=0, event_type="ACCESS_GRANTED",
        timestamp=datetime(2026, 12, 20, 12, 1, 0, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no="0002", sql_synced=False,
    )
    ev_err = AccessEvent(
        event_id=f"dev{dev.id}:e1", employee_id=0, event_type="ACCESS_GRANTED",
        timestamp=datetime(2026, 12, 20, 12, 2, 0, tzinfo=timezone.utc),
        device_id=dev.id, device_name=dev.name, employee_no="0003",
        sql_synced=False, sql_sync_error="Simulated timeout",
    )
    db.add_all([ev_synced, ev_pending, ev_err])
    await db.flush()

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            t0 = time.perf_counter()
            r = await client.get("/api/v1/sql-server/status", headers=_bearer(admin))
            elapsed_ms = (time.perf_counter() - t0) * 1000
            assert r.status_code == 200
            assert elapsed_ms < 500
            body = r.json()
            assert body["stats"]["pending_count"] >= 2
            assert body["stats"]["error_count"] >= 1
            assert body["stats"]["synced_count"] >= 1
            assert "active_streams" in body["realtime"]
            assert body["realtime"]["fast_poll_interval_seconds"] == 20
    finally:
        app.dependency_overrides.pop(get_db, None)
        sql_server_service.invalidate_stats_cache()
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
        await db.delete(dev)
        await db.execute(delete(User).where(User.id == admin.id))
        await db.commit()


async def test_slot_busy_fast_poll_5s_active_total_and_graceful_stop(db, monkeypatch):
    import asyncio
    from contextlib import asynccontextmanager
    from app.models.device_sync_log import DeviceSyncLog
    from app.services import poller
    from app.services.alert_stream import AlertStreamManager

    # 1. Verify deployExceedMax transitions to slot_busy with 90-120s retry & 26/26 active_streams
    xml_deploy = (
        b'<ResponseStatus><statusCode>6</statusCode>'
        b'<subStatusCode>deployExceedMax</subStatusCode></ResponseStatus>'
    )
    closed_clients: list[int] = []

    class FakeBusyResp:
        status_code = 400
        headers = {}

        async def aread(self) -> bytes:
            return xml_deploy

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    def make_busy_client(stop_ev: asyncio.Event):
        class FakeClient:
            def __init__(self, **kwargs):
                self._id = id(self)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def aclose(self):
                closed_clients.append(self._id)

            def stream(self, method: str, url: str, auth=None):
                stop_ev.set()
                return FakeBusyResp()

        return FakeClient

    mgr = AlertStreamManager()
    dev_busy_info = {
        "id": 25, "name": "A.MF2.F1.5", "host": "192.0.2.25",
        "port": 80, "username": "admin", "password": "pw", "use_https": False,
    }
    stop_ev = asyncio.Event()
    monkeypatch.setattr(alert_stream.httpx, "AsyncClient", make_busy_client(stop_ev))
    await mgr._stream_device(dev_busy_info, stop_ev)

    st_busy = mgr._status[25]
    assert st_busy["sub_status_code"] == "deployExceedMax"
    assert st_busy["mode"] == "fast_poll"
    assert st_busy["fast_poll_interval"] == 20
    assert 120 <= int(st_busy["next_retry_seconds"]) <= 600
    assert "iVMS-4200" in (st_busy["last_error"] or "")

    # Simulate 24 AlertStream + 2 Fast-Poll 5s -> active_streams = 26 / 26
    mgr._status.clear()
    for i in range(1, 25):
        mgr._status[i] = {"device_id": i, "device_name": f"A.DEV.{i:02d}", "host": f"192.0.2.{i}", "state": "connected"}
    mgr._status[25] = {"device_id": 25, "device_name": "A.MF2.F1.5", "host": "192.0.2.25", "state": "slot_busy", "mode": "fast_poll", "events_received": 0}
    mgr._status[26] = {"device_id": 26, "device_name": "A.QC.2", "host": "192.0.2.32", "state": "slot_busy", "mode": "fast_poll", "events_received": 0}

    summary = mgr.get_status()
    assert summary["total_streams"] == 26
    assert summary["connected_streams"] == 24
    assert summary["slot_busy_streams"] == 2
    assert summary["fast_poll_streams"] == 2
    assert summary["active_streams"] == 26
    assert set(mgr.get_slot_busy_device_ids()) == {25, 26}

    # 2. Verify graceful stop() explicitly closes active httpx clients (TCP FIN)
    class DummyOpenClient:
        def __init__(self):
            self.closed = False

        async def aclose(self):
            self.closed = True

    c1, c2 = DummyOpenClient(), DummyOpenClient()
    mgr._active_clients[1] = c1
    mgr._active_clients[2] = c2
    await mgr.stop()
    assert c1.closed is True and c2.closed is True
    assert mgr._active_clients == {}

    # 3. Verify poller.run_fast_poll_once polls ONLY slot_busy devices, ingests events, & notifies SQL sync
    dev_ok = Device(
        name=f"A.OK-{_uid()}", host="192.0.2.210", port=80,
        username="admin", password="pw", door_count=4, is_active=True, is_online=True, status="online",
    )
    dev_shared = Device(
        name=f"A.SHARED-{_uid()}", host="192.0.2.211", port=80,
        username="admin", password="pw", door_count=4, is_active=True, is_online=True, status="online",
    )
    db.add_all([dev_ok, dev_shared])
    await db.commit()
    dev_ok_id = dev_ok.id
    dev_shared_id = dev_shared.id

    polled_hosts: list[str] = []
    notify_calls = {"count": 0}
    events_to_return = [[
        {
            "serialNo": 88001,
            "time": "2026-12-20T14:00:00+07:00",
            "major": 5,
            "minor": 1,
            "employeeNoString": "00008801",
            "name": "Fast Poll User",
            "doorNo": 1,
            "currentVerifyMode": "card",
        }
    ], []]

    class FakeFastPollAdapter:
        def __init__(self, d: Device):
            self.d = d
            self.auth_failed = False

        async def fetch_events_raw(self, start_time=None, end_time=None):
            polled_hosts.append(self.d.host)
            return events_to_return.pop(0) if events_to_return else []

    @asynccontextmanager
    async def fake_session_factory():
        yield db

    fake_mgr = AlertStreamManager()
    fake_mgr._status[dev_ok.id] = {"device_id": dev_ok.id, "device_name": dev_ok.name, "host": dev_ok.host, "state": "connected", "events_received": 0}
    fake_mgr._status[dev_shared.id] = {"device_id": dev_shared.id, "device_name": dev_shared.name, "host": dev_shared.host, "state": "slot_busy", "events_received": 0}

    monkeypatch.setattr(poller, "async_session_factory", fake_session_factory)
    monkeypatch.setattr(alert_stream, "alert_stream_manager", fake_mgr)
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: FakeFastPollAdapter(d))
    monkeypatch.setattr(sql_server_service, "notify_new_events", lambda: notify_calls.__setitem__("count", notify_calls["count"] + 1))

    try:
        res1 = await poller.run_fast_poll_once()
        assert res1["device_ids"] == [dev_shared.id]
        assert res1["synced"] == 1
        assert polled_hosts == [dev_shared.host]
        assert notify_calls["count"] == 1
        assert fake_mgr._status[dev_shared.id]["events_received"] == 1
        assert fake_mgr._status[dev_shared.id]["last_event_at"] is not None

        # Second fast-poll with 0 new events must NOT spam DeviceSyncLog with NO_NEW rows
        logs_before = len((await db.execute(
            select(DeviceSyncLog).where(DeviceSyncLog.device_id == dev_shared.id)
        )).scalars().all())
        res2 = await poller.run_fast_poll_once()
        assert res2["synced"] == 0
        logs_after = len((await db.execute(
            select(DeviceSyncLog).where(DeviceSyncLog.device_id == dev_shared.id)
        )).scalars().all())
        assert logs_after == logs_before
    finally:
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id.in_([dev_ok_id, dev_shared_id])))
        await db.execute(delete(DeviceSyncLog).where(DeviceSyncLog.device_id.in_([dev_ok_id, dev_shared_id])))
        await db.execute(delete(Device).where(Device.id.in_([dev_ok_id, dev_shared_id])))
        await db.commit()

import json
import uuid
from unittest.mock import patch

import httpx
import pytest
from sqlalchemy import delete

from app.adapters.hikvision_adapter import (
    HikvisionAdapter,
    _parse_acs_work_status_xml,
    parse_acs_work_status,
)
from app.models.device import Device
from app.services import device_service
from app.services.factory_catalog import dump_door_labels

def _uid() -> str:
    return uuid.uuid4().hex[:8]


def test_parse_acs_work_status_k2604t_4_doors_reader_ids():
    """Verify real DS-K2604T JSON format with 1-based cardReaderOnlineStatus IDs."""
    payload = {
        "AcsWorkStatus": {
            "doorLockStatus": [0, 1, 2, 0],
            "doorStatus": [4, 2, 3, 1],
            "magneticStatus": [1, 0, 0, 3],
            "cardReaderOnlineStatus": [1, 3, 7],  # Door 1 (R1), Door 2 (R3), Door 4 (R7); Door 3 absent
            "powerSupplyStatus": "ACPowerSupply",
            "cardNum": 12,
        }
    }
    parsed = parse_acs_work_status(payload, door_count=4)
    assert parsed["supported"] is True
    assert parsed["message"] == "OK"
    assert len(parsed["doors"]) == 4

    d1, d2, d3, d4 = parsed["doors"]
    assert d1["door_no"] == 1
    assert d1["lock_state"] == "locked"
    assert d1["magnetic_state"] == "open"
    assert d1["mode_state"] == "normal"
    assert d1["reader_online"] is True
    assert d1["online_readers"] == [1]
    assert d1["is_alarm"] is False

    assert d2["lock_state"] == "unlocked"
    assert d2["magnetic_state"] == "closed"
    assert d2["mode_state"] == "remain_open"
    assert d2["reader_online"] is True

    assert d3["lock_state"] == "alarm"
    assert d3["mode_state"] == "remain_closed"
    assert d3["reader_online"] is False
    assert d3["online_readers"] == []
    assert d3["is_alarm"] is True

    assert d4["lock_state"] == "locked"
    assert d4["magnetic_state"] == "alarm"
    assert d4["mode_state"] == "sleep"
    assert d4["reader_online"] is True
    assert d4["online_readers"] == [7]
    assert d4["is_alarm"] is True


def test_parse_acs_work_status_bitmap_and_single_reader_on_4door():
    """Verify both 8-element 0/1 reader bitmap and single-reader [1] on 4-door controller."""
    payload_bitmap = {
        "AcsWorkStatus": {
            "doorLockStatus": [0, 0, 0, 0],
            "doorStatus": [0, 4, 4, 4],
            "magneticStatus": [0, 0, 0, 0],
            "cardReaderOnlineStatus": [1, 0, 0, 1, 0, 0, 1, 1],
        }
    }
    parsed = parse_acs_work_status(payload_bitmap, door_count=4)
    assert [d["reader_online"] for d in parsed["doors"]] == [True, True, False, True]
    assert parsed["doors"][0]["mode_state"] == "normal"

    # Real A.MF2.F1.4 payload: 4-door DS-K2604T with only Door 1 reader wired -> [1]
    payload_single_wired = {
        "AcsWorkStatus": {
            "doorLockStatus": [0, 0, 0, 0],
            "doorStatus": [4, 4, 4, 4],
            "magneticStatus": [0, 0, 0, 0],
            "cardReaderOnlineStatus": [1],
        }
    }
    parsed2 = parse_acs_work_status(payload_single_wired, door_count=4)
    assert [d["reader_online"] for d in parsed2["doors"]] == [True, False, False, False]


def test_parse_acs_work_status_k1t320_1_door():
    """Verify real DS-K1T320MFWX 1-door payload."""
    payload = {
        "AcsWorkStatus": {
            "doorLockStatus": [0],
            "doorStatus": [4],
            "magneticStatus": [0],
            "cardReaderOnlineStatus": [1],
            "netStatus": "connect",
        }
    }
    parsed = parse_acs_work_status(payload, door_count=1)
    assert parsed["supported"] is True
    assert len(parsed["doors"]) == 1
    d1 = parsed["doors"][0]
    assert d1["door_no"] == 1
    assert d1["lock_state"] == "locked"
    assert d1["magnetic_state"] == "closed"
    assert d1["mode_state"] == "normal"
    assert d1["reader_online"] is True


def test_parse_acs_work_status_attendance_terminal_no_doors():
    """Verify DS-K1A802AMF-B T&A payload with no door relay arrays."""
    payload = {
        "AcsWorkStatus": {
            "powerSupplyStatus": "ACPowerSupply",
            "cardReaderOnlineStatus": [1],
            "cardNum": 17,
        }
    }
    parsed = parse_acs_work_status(payload, door_count=0)
    assert parsed["supported"] is False
    assert parsed["doors"] == []
    assert "Máy chấm công" in parsed["message"]


@pytest.mark.asyncio
async def test_adapter_get_door_statuses_xml_fallback_and_401():
    """Verify XML fallback when JSON endpoint is unsupported, and 401 circuit breaker."""
    xml_body = """<?xml version="1.0" encoding="UTF-8"?>
    <AcsWorkStatus version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">
      <doorLockStatus>0,1</doorLockStatus>
      <doorStatus>4,2</doorStatus>
      <magneticStatus>0,1</magneticStatus>
      <cardReaderOnlineStatus>1,3</cardReaderOnlineStatus>
    </AcsWorkStatus>"""

    assert _parse_acs_work_status_xml(xml_body) is not None

    seen_calls: list[tuple[str, str]] = []

    def handler_xml(request: httpx.Request) -> httpx.Response:
        seen_calls.append((request.method, str(request.url.raw_path, "utf-8")))
        if "format=json" in str(request.url):
            return httpx.Response(400, text="<ResponseStatus><subStatusCode>notSupport</subStatusCode></ResponseStatus>")
        return httpx.Response(200, text=xml_body)

    adapter = HikvisionAdapter(
        {"host": "10.0.0.1", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler_xml),
    )
    res = await adapter.get_door_statuses(door_count=2)
    assert res["ok"] is True
    assert res["supported"] is True
    assert len(res["doors"]) == 2
    assert res["doors"][0]["lock_state"] == "locked"
    assert res["doors"][1]["lock_state"] == "unlocked"
    assert res["doors"][1]["mode_state"] == "remain_open"
    assert res["doors"][1]["magnetic_state"] == "open"
    assert all(m == "GET" for m, _ in seen_calls)

    # 401 Circuit Breaker: must stop immediately without falling back to XML
    calls_401: list[str] = []

    def handler_401(request: httpx.Request) -> httpx.Response:
        calls_401.append(str(request.url))
        return httpx.Response(
            401,
            headers={"WWW-Authenticate": 'Digest realm="hik", nonce="abc123", qop="auth"'},
            text="Unauthorized",
        )

    adapter_401 = HikvisionAdapter(
        {"host": "10.0.0.2", "port": 80, "username": "admin", "password": "bad"},
        transport=httpx.MockTransport(handler_401),
    )
    res_401 = await adapter_401.get_door_statuses(door_count=4)
    assert res_401["ok"] is False
    assert res_401["auth_error"] is True
    assert adapter_401.auth_failed is True
    # Only the single GET + 1 Digest retry for JSON (never attempts XML fallback after 401)
    assert all("format=json" in u for u in calls_401)


@pytest.mark.asyncio
async def test_api_doors_status_batch_single_and_circuit_breaker(db):
    """Integration test for GET /api/v1/devices/doors/status, /{id}/doors/status, and /doors UI."""
    from app.core.database import get_db
    from app.core.security import create_access_token, hash_password
    from app.main import app
    from app.models.user import User

    tag = _uid()
    area = f"TestArea_{tag}"

    dev_4d = Device(
        name=f"T.QC.1.{tag}",
        host=f"10.99.1.{int(tag[:2], 16) % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        device_type="ACS",
        area_name=area,
        door_count=4,
        door_labels=dump_door_labels({
            "1": {"code": "R.T.1", "name": "Cửa 1", "room_no": "1001", "area": area},
            "2": {"code": "R.T.2", "name": "Cửa 2", "room_no": "1002", "area": area},
            "3": {"code": "R.T.3", "name": "Cửa 3", "room_no": "1003", "area": area},
            "4": {"code": "", "name": "Dự phòng (Kênh 4)", "room_no": "", "area": "Dự phòng"},
        }),
        is_active=True,
        is_online=True,
        status="online",
        supports_remote_door=True,
    )
    dev_1d = Device(
        name=f"T.CT.1.{tag}",
        host=f"10.99.2.{int(tag[:2], 16) % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K1T320MFWX",
        device_type="ACS",
        area_name=area,
        door_count=1,
        door_labels=dump_door_labels({"1": {"code": "CT", "name": "Canteen", "room_no": "", "area": area}}),
        is_active=True,
        is_online=True,
        status="online",
        supports_remote_door=True,
    )
    dev_ta = Device(
        name=f"T.CC.1.{tag}",
        host=f"10.99.3.{int(tag[:2], 16) % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K1A802AMF-B",
        device_type="T&A",
        area_name=area,
        door_count=0,
        is_active=True,
        is_online=True,
        status="online",
        supports_remote_door=False,
    )
    dev_auth_err = Device(
        name=f"T.ERR.1.{tag}",
        host=f"10.99.4.{int(tag[:2], 16) % 200 + 10}",
        port=80,
        username="admin",
        password="bad",
        model="DS-K2604T",
        area_name=area,
        door_count=4,
        is_active=True,
        is_online=False,
        status="auth_error",
        last_error="HTTP 401",
    )
    dev_offline = Device(
        name=f"T.OFF.1.{tag}",
        host=f"10.99.5.{int(tag[:2], 16) % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        area_name=area,
        door_count=4,
        is_active=True,
        is_online=False,
        status="offline",
    )
    created_devs = [dev_4d, dev_1d, dev_ta, dev_auth_err, dev_offline]
    db.add_all(created_devs)
    await db.flush()

    probed_hosts: list[str] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        probed_hosts.append(host)
        assert request.method == "GET"
        if host == dev_4d.host:
            return httpx.Response(
                200,
                text=json.dumps({
                    "AcsWorkStatus": {
                        "doorLockStatus": [0, 1, 0, 0],
                        "doorStatus": [4, 2, 4, 4],
                        "magneticStatus": [1, 0, 0, 0],
                        "cardReaderOnlineStatus": [1, 3, 5],
                    }
                }),
            )
        if host == dev_1d.host:
            return httpx.Response(
                200,
                text=json.dumps({
                    "AcsWorkStatus": {
                        "doorLockStatus": [0],
                        "doorStatus": [4],
                        "magneticStatus": [0],
                        "cardReaderOnlineStatus": [1],
                    }
                }),
            )
        raise AssertionError(f"Should NOT probe skipped/T&A/offline/auth_error host: {host}")

    viewer_user = User(
        username=f"viewer_{tag}",
        password_hash=hash_password("pw"),
        role="VIEWER",
        is_active=True,
    )
    db.add(viewer_user)
    await db.flush()
    viewer_token = create_access_token(data={"sub": viewer_user.username, "role": "VIEWER"})

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        with patch.object(
            device_service,
            "adapter_for_device",
            side_effect=lambda d: HikvisionAdapter(d, transport=httpx.MockTransport(mock_handler)),
        ):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # Unauthenticated rejected
                r_unauth = await client.get("/api/v1/devices/doors/status")
                assert r_unauth.status_code == 401

                # VIEWER role allowed (ANY_ROLE)
                client.cookies.set("access_token", viewer_token)
                r = await client.get("/api/v1/devices/doors/status", params={"area_name": area})
                assert r.status_code == 200
                data = r.json()

                # Only the 2 online door controllers were queried via ISAPI
                assert set(probed_hosts) == {dev_4d.host, dev_1d.host}
                assert dev_ta.host not in probed_hosts
                assert dev_auth_err.host not in probed_hosts
                assert dev_offline.host not in probed_hosts

                s = data["summary"]
                assert s["total_devices"] == 5
                assert s["attendance_devices"] == 1
                assert s["auth_error_devices"] == 1
                assert s["offline_devices"] == 1
                assert s["total_channels"] == 5
                assert s["active_doors"] == 4
                assert s["spare_channels"] == 1
                assert s["unlocked"] == 1
                assert s["magnetic_open"] == 1
                assert s["open_any"] == 2  # Door 1 magnetic open + Door 2 unlocked
                assert s["remain_open"] == 1
                assert s["locked"] == 2  # dev_4d Door 3 + dev_1d Door 1

                by_id = {d["device_id"]: d for d in data["devices"]}
                assert by_id[dev_ta.id]["ok"] is True
                assert by_id[dev_ta.id]["is_attendance_only"] is True
                assert "Máy chấm công" in by_id[dev_ta.id]["message"]
                assert by_id[dev_auth_err.id]["auth_error"] is True
                assert by_id[dev_auth_err.id]["skipped"] is True
                assert by_id[dev_offline.id]["skipped"] is True
                assert by_id[dev_4d.id]["doors"][3]["is_spare"] is True
                assert by_id[dev_4d.id]["doors"][3]["reader_online"] is False

                # Single-device endpoint
                r_one = await client.get(f"/api/v1/devices/{dev_4d.id}/doors/status")
                assert r_one.status_code == 200
                one = r_one.json()
                assert one["ok"] is True
                assert len(one["doors"]) == 4
                assert one["doors"][1]["mode_state"] == "remain_open"

                # 404 for nonexistent device
                r_404 = await client.get("/api/v1/devices/9999999/doors/status")
                assert r_404.status_code == 404

                # /doors page renders live status summary & refresh controls
                r_page = await client.get("/doors", params={"area": area})
                assert r_page.status_code == 200
                assert "doorSummaryBar" in r_page.text
                assert "Làm mới trạng thái" in r_page.text
                assert "/api/v1/devices/doors/status" in r_page.text
                assert "Máy chấm công (không có relay cửa)" in r_page.text
    finally:
        app.dependency_overrides.pop(get_db, None)

    await db.delete(viewer_user)
    await db.execute(delete(Device).where(Device.id.in_([d.id for d in created_devs])))
    await db.flush()


@pytest.mark.asyncio
async def test_api_doors_status_live_401_trips_circuit_breaker(db):
    """If an online device suddenly returns HTTP 401 during status poll, persist auth_error."""
    from app.core.database import get_db
    from app.core.security import create_access_token, hash_password
    from app.main import app
    from app.models.user import User

    tag = _uid()
    area = f"Area401_{tag}"
    dev = Device(
        name=f"T.401.{tag}",
        host=f"10.98.1.{int(tag[:2], 16) % 200 + 10}",
        port=80,
        username="admin",
        password="wrong",
        model="DS-K2604T",
        area_name=area,
        door_count=4,
        is_active=True,
        is_online=True,
        status="online",
    )
    user = User(username=f"hr_{tag}", password_hash=hash_password("pw"), role="HR", is_active=True)
    db.add_all([dev, user])
    await db.flush()
    token = create_access_token(data={"sub": user.username, "role": "HR"})

    def handler_401(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            headers={"WWW-Authenticate": 'Digest realm="hik", nonce="n1", qop="auth"'},
            text="Unauthorized",
        )

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        with patch.object(
            device_service,
            "adapter_for_device",
            side_effect=lambda d: HikvisionAdapter(d, transport=httpx.MockTransport(handler_401)),
        ):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                client.cookies.set("access_token", token)
                r = await client.get("/api/v1/devices/doors/status", params={"area_name": area})
                assert r.status_code == 200
                data = r.json()
                assert data["devices"][0]["auth_error"] is True
                assert data["devices"][0]["status"] == "auth_error"
    finally:
        app.dependency_overrides.pop(get_db, None)

    await db.refresh(dev)
    assert dev.status == "auth_error"
    assert dev.is_online is False

    await db.delete(user)
    await db.delete(dev)
    await db.flush()

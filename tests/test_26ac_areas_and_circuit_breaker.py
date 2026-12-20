import asyncio
import uuid
from unittest.mock import patch

import httpx
import pytest
from sqlalchemy import delete, select

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.security import is_encrypted_secret
from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.device import Device
from app.models.person import Person
from app.models.person_folder import PersonFolder
from app.services import (
    access_group_service,
    device_import_service,
    device_service,
    event_service,
    factory_catalog,
    folder_service,
)
from app.services.alert_stream import AlertStreamManager
from app.services.factory_catalog import (
    match_isapi_door_name,
    parse_door_labels,
    parse_doors_markdown,
)

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


def _synthetic_seed() -> dict:
    """Self-contained synthetic catalog fixture with RFC1918 10.0.x.x IPs and dummy passwords."""
    return {
        "area_names": [
            "1. Lab & QA (LAB)",
            "2. Warehouse (WH1)",
            "3. Utilities (UTIL)",
            "4. Production (PROD)",
        ],
        "dismantled_hosts": ["10.0.1.99"],
        "devices": [
            {
                "name": "AC.LAB.1",
                "host": "10.0.1.11",
                "port": 80,
                "model": "DS-K2604T",
                "serial": "TEST-SN-LAB-01",
                "username": "admin",
                "password": "test-pass-123",
                "door_count": 4,
                "device_type": "Access Controller",
                "area_name": "1. Lab & QA (LAB)",
                "door_labels": {
                    "1": {"code": "R.LAB.1", "name": "Lab Entry 1", "room_no": "1001", "area": "Lab"},
                    "2": {"code": "R.LAB.2", "name": "Lab Entry 2", "room_no": "1002", "area": "Lab"},
                    "3": {"code": "R.LAB.3", "name": "Microbiology Room", "room_no": "1003", "area": "Lab"},
                    "4": {"code": "R.LAB.4", "name": "Sample Incubation", "room_no": "1004", "area": "Lab"},
                },
            },
            {
                "name": "AC.WH1.1",
                "host": "10.0.1.12",
                "port": 80,
                "model": "DS-K2604T",
                "serial": "TEST-SN-WH1-01",
                "username": "admin",
                "password": "test-pass-123",
                "door_count": 4,
                "device_type": "Access Controller",
                "area_name": "2. Warehouse (WH1)",
                "door_labels": {
                    "1": {"code": "R.WH1.F1.5", "name": "Dispensing Airlock 1", "room_no": "2005", "area": "WH1"},
                    "2": {"code": "R.WH1.F1.6", "name": "Dispensing Airlock 2", "room_no": "2006", "area": "WH1"},
                    "3": {"code": "R.WH1.F1.7", "name": "Dispensing Airlock 3", "room_no": "2007", "area": "WH1"},
                    "4": {"code": "R.WH1.F1.8", "name": "Dispensing Airlock 4", "room_no": "2008", "area": "WH1"},
                },
            },
            {
                "name": "AC.UTIL.1",
                "host": "10.0.1.13",
                "port": 80,
                "model": "DS-K2604T",
                "serial": "TEST-SN-UTIL-01",
                "username": "admin",
                "password": "test-pass-123",
                "door_count": 4,
                "device_type": "Access Controller",
                "area_name": "3. Utilities (UTIL)",
                "door_labels": {
                    "1": {"code": "R.UTIL.1", "name": "Air Compressor Room", "room_no": "3001", "area": "Utilities"},
                    "2": {"code": "R.UTIL.2", "name": "BMS Control Room", "room_no": "3002", "area": "Utilities"},
                    "3": {"code": "R.UTIL.3", "name": "RO Water Room", "room_no": "3003", "area": "Utilities"},
                    "4": {"code": "", "name": "Dự phòng (Kênh 4)", "room_no": "", "area": "Dự phòng"},
                },
            },
            {
                "name": "AC.PROD.1",
                "host": "10.0.1.14",
                "port": 80,
                "model": "DS-K2604T",
                "serial": "TEST-SN-PROD-01",
                "username": "admin",
                "password": "test-pass-123",
                "door_count": 4,
                "device_type": "Access Controller",
                "area_name": "4. Production (PROD)",
                "door_labels": {
                    "1": {"code": "R.PRD.08", "name": "Mould Room 1", "room_no": "4058", "area": "Production", "isapi_door_name": "R.PRD.7"},
                    "2": {"code": "R.PRD.8", "name": "Mould Room 2", "room_no": "4070", "area": "Production", "isapi_door_name": "R.PRD.8"},
                    "3": {"code": "R.PRD.09", "name": "Compressed Air 2", "room_no": "4027", "area": "Utilities"},
                    "4": {"code": "", "name": "Dự phòng (Kênh 4)", "room_no": "", "area": "Dự phòng"},
                },
            },
        ],
        "isapi_door_rules": {
            "keyword_room_rules": [
                {"contains": "COMPRESSOR", "host": "10.0.1.13", "room_no": "3001"},
                {"contains": "BMS", "room_no": "3002"},
                {"contains": "INCUBATION", "room_no": "1004"},
                {"exact_or_prefix": "RO", "host": "10.0.1.13", "room_no": "3003"},
            ],
            "code_room_overrides": {
                "R.PRD.7": "4058",
            },
            "code_disambiguation": {
                "R.PRD.8": {
                    "default_room_no": "4070",
                    "alt_room_no": "4058",
                    "alt_triggers": ["4058", "R.PRD.08"],
                }
            },
            "code_prefix_rewrites": {
                "R.UTL.1": "R.UTIL.1",
            },
        },
        "doors_markdown": (
            "|Id|Name|IsActive|MAPHONG|stt|ApproverId|OwnerDepartment|AccessPoints|\n"
            "|--|----|--------|-------|---|----------|---------------|------------|\n"
            "|1|Lab Entrance<br>QA Entrance|1|01|1||Lab|R.LAB.1, R.LAB.2|\n"
            "|2|Microbiology<br>Microbial Room|1|01|2||Lab|R.LAB.3 (1003), R.LAB.4 (1004)|\n"
            "|3|Dispensing<br>Warehouse Dispensing|1|02|3||WH1|R.WH1.F1.5..8 (2005, 2006, 2007, 2008)|\n"
            "|4|BMS-EMS|1|03|4||Utilities|R.UTIL.2 (3002)|\n"
            "|5|Mould Room 2<br>Packaging Mould|1|04|5||Production|R.PRD.8 (4070)|\n"
            "|6|Mould Room 1<br>Main Mould|1|04|6||Production|R.PRD.08 (4058)|\n"
        ),
    }


@pytest.fixture
def synthetic_catalog():
    factory_catalog.apply_seed_data(_synthetic_seed())
    try:
        yield factory_catalog
    finally:
        factory_catalog.reload_factory_catalog()


async def test_seed_devices_areas_and_door_labels(db, synthetic_catalog):
    hosts = [d["host"] for d in synthetic_catalog.DEFAULT_DEVICES]
    assert len(hosts) == 4
    assert "10.0.1.99" not in hosts

    dismantled = Device(
        name="AC.OLD.1",
        host="10.0.1.99",
        port=80,
        username="admin",
        password="old",
        door_count=4,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dismantled)
    await db.flush()

    created = await device_service.seed_default_devices(db)
    await db.flush()
    assert created == 4
    assert await device_service.seed_default_devices(db) == 0

    rows = list((await db.execute(select(Device).where(Device.host.in_(hosts)))).scalars().all())
    assert len(rows) == 4
    assert set(synthetic_catalog.AREA_NAMES) == {d.area_name for d in rows}

    # Device passwords must be stored encrypted at rest
    for d in rows:
        assert is_encrypted_secret(d.password)
        assert "test-pass-123" not in d.password

    lab1 = next(d for d in rows if d.host == "10.0.1.11")
    ser = device_service.serialize_device(lab1)
    assert ser["area_name"] == synthetic_catalog.AREA_NAMES[0]
    assert "password" not in ser
    assert ser["door_labels"]["1"]["code"] == "R.LAB.1"
    assert ser["door_labels"]["3"]["room_no"] == "1003"
    assert any("R.LAB.3" in dl["display"] and "1003" in dl["display"] for dl in ser["door_label_list"])

    await db.refresh(dismantled)
    assert dismantled.is_active is False
    assert dismantled.is_online is False

    await db.execute(delete(Device).where(Device.host.in_(hosts + ["10.0.1.99"])))
    await db.flush()


async def test_parse_groups_markdown_and_seed_doors(db, synthetic_catalog):
    specs = parse_doors_markdown(synthetic_catalog.FACTORY_DOORS_MARKDOWN)
    assert len(specs) == 6
    assert len(synthetic_catalog.STANDARD_ACCESS_GROUPS) == 6
    assert [s["stt"] for s in specs] == [1, 2, 3, 4, 5, 6]
    assert sum(len(s["door_refs"]) for s in specs) == 11

    for s in specs:
        assert "<br" not in s["name"].lower()
        assert "<br" not in s["description"].lower()
    bms = next(s for s in specs if s["name"] == "BMS-EMS")
    assert bms["stt"] == 4 and bms["name_en"] == ""

    disp = next(s for s in specs if s["source_id"] == 3)
    assert disp["door_refs"] == [
        {"code": "R.WH1.F1.5", "room_no": "2005"},
        {"code": "R.WH1.F1.6", "room_no": "2006"},
        {"code": "R.WH1.F1.7", "room_no": "2007"},
        {"code": "R.WH1.F1.8", "room_no": "2008"},
    ]

    hosts = [d["host"] for d in synthetic_catalog.DEFAULT_DEVICES]
    await device_service.seed_default_devices(db)
    await folder_service.ensure_default_folder(db)
    await folder_service.ensure_area_folders(db)

    await db.execute(delete(AccessGroupDoor))
    await db.execute(delete(AccessGroupMember))
    await db.execute(delete(AccessGroup))
    await db.flush()

    res = await access_group_service.seed_standard_access_groups(db, only_if_empty=True)
    assert res["created"] == 6
    assert res["total"] == 6
    assert res["total_doors"] == 11
    assert res["unmapped"] == []

    listed = await access_group_service.list_groups(db)
    assert len(listed) == 6
    by_name = {r["group"].name: r["group"] for r in listed}
    devs = {d.host: d for d in (await db.execute(select(Device).where(Device.host.in_(hosts)))).scalars().all()}

    prod_labels = parse_door_labels(devs["10.0.1.14"].door_labels)
    assert prod_labels["1"]["code"] == "R.PRD.08" and prod_labels["1"]["room_no"] == "4058"
    assert prod_labels["2"]["code"] == "R.PRD.8" and prod_labels["2"]["room_no"] == "4070"

    m2_doors = await access_group_service.get_group_doors(db, by_name["Mould Room 2"].id)
    assert [(d.device_id, d.door_no) for d in m2_doors] == [(devs["10.0.1.14"].id, 2)]

    m1_doors = await access_group_service.get_group_doors(db, by_name["Mould Room 1"].id)
    assert [(d.device_id, d.door_no) for d in m1_doors] == [(devs["10.0.1.14"].id, 1)]

    # Flexible code matching (floorless R.WH1.6 -> R.WH1.F1.6 & room_no disambiguation)
    resolved_flex, unmapped_flex = access_group_service.resolve_door_refs_for_devices(
        list(devs.values()),
        [{"code": "R.WH1.6", "room_no": ""}, {"code": "R.PRD.08", "room_no": "4070"}],
    )
    assert unmapped_flex == []
    assert sorted(resolved_flex) == sorted([
        (devs["10.0.1.12"].id, 2),
        (devs["10.0.1.14"].id, 2),
    ])

    # Startup seed with only_if_empty=True skips when table is non-empty
    default_folder = await folder_service.ensure_default_folder(db)
    person = Person(employee_no=f"STD_{_uid()}", full_name="Test Member", folder_id=default_folder.id, status="active")
    db.add(person)
    await db.flush()
    await access_group_service.add_members(db, by_name["Lab Entrance"].id, [person.id])
    await access_group_service.delete_group(db, by_name["BMS-EMS"].id)
    res2 = await access_group_service.seed_standard_access_groups(db, only_if_empty=True)
    assert res2["created"] == 0 and res2["skipped_non_empty"] is True
    assert len(await access_group_service.list_groups(db)) == 5

    await db.execute(delete(AccessGroupDoor))
    await db.execute(delete(AccessGroupMember))
    await db.execute(delete(AccessGroup))
    await db.delete(person)
    await db.execute(delete(PersonFolder).where(PersonFolder.name.in_(synthetic_catalog.AREA_NAMES)))
    await db.execute(delete(Device).where(Device.host.in_(hosts)))
    await db.flush()


async def test_adapter_401_circuit_breaker_single_digest_round():
    """On HTTP 401, HikvisionAdapter must stop after 1 Digest attempt and short-circuit subsequent calls."""
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        has_auth = "authorization" in {k.lower() for k in request.headers.keys()}
        calls.append({"path": request.url.path, "has_auth": has_auth})
        return httpx.Response(
            401,
            headers={"WWW-Authenticate": 'Digest realm="DS-K2604T", qop="auth", nonce="abc123"'},
            text="Unauthorized",
        )

    adapter = HikvisionAdapter(
        {"host": "10.0.99.99", "port": 80, "username": "admin", "password": "wrong"},
        transport=httpx.MockTransport(handler),
    )
    health = await adapter.get_health()
    assert health["online"] is False
    assert health["auth_error"] is True
    assert health["status_code"] == 401
    assert adapter.auth_failed is True
    assert len(calls) == 2
    assert calls[0]["has_auth"] is False
    assert calls[1]["has_auth"] is True

    caps = await adapter.get_remote_door_capabilities()
    assert caps["supported"] is False
    doors = await adapter.get_door_params(4)
    assert doors == {}
    assert len(calls) == 2


async def test_device_401_circuit_breaker_skips_poller_and_recovers(db):
    host = f"10.88.1.{uuid.uuid4().int % 200 + 10}"
    dev = await device_service.create_device(db, {
        "name": f"CB_{_uid()}", "host": host, "port": 80, "username": "admin",
        "password": "wrong", "door_count": 4, "is_active": True,
    })

    probe_hits = {"count": 0}

    def handler_401(request: httpx.Request) -> httpx.Response:
        probe_hits["count"] += 1
        return httpx.Response(
            401,
            headers={"WWW-Authenticate": 'Digest realm="DS-K2604T", qop="auth", nonce="xyz"'},
            text="Unauthorized",
        )

    def make_401_adapter(d: Device) -> HikvisionAdapter:
        return HikvisionAdapter(d, transport=httpx.MockTransport(handler_401))

    with patch.object(device_service, "adapter_for_device", side_effect=make_401_adapter):
        results1 = await device_service.check_all_devices(db)
        row1 = next(r for r in results1 if r["id"] == dev.id)
        assert row1["online"] is False and row1["auth_error"] is True and row1["status"] == "auth_error"
        await db.refresh(dev)
        assert dev.status == "auth_error"
        hits_after_first = probe_hits["count"]
        assert hits_after_first > 0

        results2 = await device_service.check_all_devices(db)
        row2 = next(r for r in results2 if r["id"] == dev.id)
        assert row2["skipped"] is True and row2["status"] == "auth_error"
        assert probe_hits["count"] == hits_after_first

        ev_res = await event_service.sync_device_events(db, dev)
        assert ev_res["status"] == "SKIPPED_AUTH_ERROR"
        assert probe_hits["count"] == hits_after_first

        imp_res = await device_import_service.preview_import_from_devices(db, device_ids=[dev.id])
        assert imp_res["scanned_devices"][0]["ok"] is False
        assert probe_hits["count"] == hits_after_first

    updated = await device_service.update_device(db, dev.id, {"password": "correct_password"})
    assert updated.status == "offline"
    assert updated.last_error is None
    assert is_encrypted_secret(updated.password)

    def handler_ok(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ISAPI/System/deviceInfo":
            return httpx.Response(200, text=(
                '<?xml version="1.0"?><DeviceInfo><model>DS-K2604T</model>'
                '<serialNumber>SN-OK</serialNumber><firmwareVersion>V1.1</firmwareVersion>'
                '<deviceType>Access Controller</deviceType></DeviceInfo>'
            ))
        if request.url.path == "/ISAPI/AccessControl/RemoteControl/door/capabilities":
            return httpx.Response(200, text='<RemoteControlDoorCap><doorNo min="1" max="4"/></RemoteControlDoorCap>')
        return httpx.Response(404, text="not found")

    with patch.object(
        device_service,
        "adapter_for_device",
        side_effect=lambda d: HikvisionAdapter(d, transport=httpx.MockTransport(handler_ok)),
    ):
        t_res = await device_service.test_device_connection(updated, update=True, db=db)
        assert t_res["online"] is True and t_res["status"] == "online"

    await device_service.delete_device(db, dev.id)
    await db.flush()


async def test_alert_stream_401_circuit_breaker_stops_without_reconnect():
    mgr = AlertStreamManager()
    tripped: list[int] = []

    async def fake_trip(device_id: int) -> None:
        tripped.append(device_id)

    mgr._trip_auth_error = fake_trip  # type: ignore[method-assign]
    requests_seen = {"n": 0}

    def handler_401(request: httpx.Request) -> httpx.Response:
        requests_seen["n"] += 1
        return httpx.Response(
            401,
            headers={"WWW-Authenticate": 'Digest realm="DS-K2604T", qop="auth", nonce="n1"'},
            text="Unauthorized",
        )

    orig_async_client = httpx.AsyncClient

    def patched_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler_401)
        return orig_async_client(*args, **kwargs)

    stop_event = asyncio.Event()
    dev_info = {
        "id": 777, "name": "AC.TEST.1", "host": "10.0.1.45", "port": 80,
        "username": "admin", "password": "wrong", "use_https": False,
    }
    with patch("app.services.alert_stream.httpx.AsyncClient", side_effect=patched_client):
        await asyncio.wait_for(mgr._stream_device(dev_info, stop_event), timeout=5.0)

    assert tripped == [777]
    assert mgr._status[777]["state"] == "auth_error"
    assert mgr._status[777]["reconnects"] == 0
    assert requests_seen["n"] == 2


async def test_get_door_params_and_isapi_name_matching(synthetic_catalog):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ISAPI/AccessControl/Door/param/1":
            return httpx.Response(200, text='<DoorParam><doorName>R.WH1.F1.5 Dispensing</doorName></DoorParam>')
        if request.url.path == "/ISAPI/AccessControl/Door/param/2":
            return httpx.Response(200, json={"DoorParam": {"doorName": "R.WH1.F1.6 2006"}})
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "10.0.1.12", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )
    params = await adapter.get_door_params(4)
    assert params[1]["door_name"] == "R.WH1.F1.5 Dispensing"
    assert params[2]["door_name"] == "R.WH1.F1.6 2006"

    assert match_isapi_door_name(params[1]["door_name"])["code"] == "R.WH1.F1.5"
    assert match_isapi_door_name("R.WH1.6 Airlock")["code"] == "R.WH1.F1.6"
    assert match_isapi_door_name("R.PRD.7", "10.0.1.14")["room_no"] == "4058"
    assert match_isapi_door_name("R.PRD.8", "10.0.1.14")["room_no"] == "4070"
    assert match_isapi_door_name("INCUBATION")["code"] == "R.LAB.4"
    assert match_isapi_door_name("COMPRESSOR", "10.0.1.13")["code"] == "R.UTIL.1"
    assert match_isapi_door_name("BMS")["code"] == "R.UTIL.2"
    assert match_isapi_door_name("RO", "10.0.1.13")["code"] == "R.UTIL.3"
    assert match_isapi_door_name("NA") is None


async def test_rescan_doors_api_reconciles_access_groups_readonly(db, synthetic_catalog):
    from app.core.database import get_db
    from app.core.security import create_access_token, hash_password
    from app.main import app
    from app.models.audit_log import AuditLog
    from app.models.user import User

    hosts = [d["host"] for d in synthetic_catalog.DEFAULT_DEVICES]
    await device_service.seed_default_devices(db)
    await db.execute(delete(AccessGroupDoor))
    await db.execute(delete(AccessGroupMember))
    await db.execute(delete(AccessGroup))
    await access_group_service.seed_standard_access_groups(db, only_if_empty=True)
    await db.flush()

    prod1 = (await db.execute(select(Device).where(Device.host == "10.0.1.14"))).scalar_one()
    methods_seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods_seen.append(request.method)
        if request.url.path == "/ISAPI/AccessControl/Door/param/1":
            return httpx.Response(200, text="<DoorParam><doorName>R.PRD.8</doorName></DoorParam>")
        if request.url.path == "/ISAPI/AccessControl/Door/param/2":
            return httpx.Response(200, text="<DoorParam><doorName>R.PRD.7</doorName></DoorParam>")
        return httpx.Response(404, text="not found")

    admin_user = User(username=f"adm_rescan_{_uid()}", password_hash=hash_password("pw"), role="ADMIN", is_active=True)
    db.add(admin_user)
    await db.flush()
    token = create_access_token(data={"sub": admin_user.username, "role": "ADMIN"})
    csrf_val = "csrf-rescan-doors-999"

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        with patch.object(
            device_service,
            "adapter_for_device",
            side_effect=lambda d: HikvisionAdapter(d, transport=httpx.MockTransport(handler)),
        ):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                client.cookies.set("access_token", token)
                client.cookies.set("csrf_token", csrf_val)
                r_no_csrf = await client.post("/api/v1/access-groups/rescan-doors", json={"device_ids": [prod1.id]})
                assert r_no_csrf.status_code == 403

                r = await client.post(
                    "/api/v1/access-groups/rescan-doors",
                    headers={"X-CSRF-Token": csrf_val},
                    json={"device_ids": [prod1.id]},
                )
                assert r.status_code == 200
                data = r.json()
                assert data["ok"] is True and data["groups_updated"] == 2
                assert all(m == "GET" for m in methods_seen)

                g_m2 = (await db.execute(select(AccessGroup).where(AccessGroup.name == "Mould Room 2"))).scalar_one()
                g_m1 = (await db.execute(select(AccessGroup).where(AccessGroup.name == "Mould Room 1"))).scalar_one()
                assert [(d.device_id, d.door_no) for d in await access_group_service.get_group_doors(db, g_m2.id)] == [(prod1.id, 1)]
                assert [(d.device_id, d.door_no) for d in await access_group_service.get_group_doors(db, g_m1.id)] == [(prod1.id, 2)]
    finally:
        app.dependency_overrides.pop(get_db, None)

    await db.execute(delete(AuditLog).where(AuditLog.actor == admin_user.username))
    await db.execute(delete(AccessGroupDoor))
    await db.execute(delete(AccessGroupMember))
    await db.execute(delete(AccessGroup))
    await db.delete(admin_user)
    await db.execute(delete(Device).where(Device.host.in_(hosts)))
    await db.commit()


async def test_read_isapi_door_names_readonly_and_ui_display(db, synthetic_catalog):
    from app.core.database import get_db
    from app.core.security import create_access_token, hash_password
    from app.main import app
    from app.models.audit_log import AuditLog
    from app.models.user import User

    hosts = [d["host"] for d in synthetic_catalog.DEFAULT_DEVICES]
    await device_service.seed_default_devices(db)
    await db.flush()

    lab1 = (await db.execute(select(Device).where(Device.host == "10.0.1.11"))).scalar_one()
    methods_seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods_seen.append(request.method)
        if request.url.path == "/ISAPI/AccessControl/Door/param/1":
            return httpx.Response(200, text="<DoorParam><doorName>LAB_DOOR_1_RAW</doorName></DoorParam>")
        if request.url.path == "/ISAPI/AccessControl/Door/param/2":
            return httpx.Response(200, text="<DoorParam><doorName>LAB_DOOR_2_RAW</doorName></DoorParam>")
        return httpx.Response(404, text="not found")

    admin_user = User(username=f"adm_isapi_{_uid()}", password_hash=hash_password("pw"), role="ADMIN", is_active=True)
    db.add(admin_user)
    await db.flush()
    token = create_access_token(data={"sub": admin_user.username, "role": "ADMIN"})
    csrf_val = "csrf-isapi-read-123"

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        with patch.object(
            device_service,
            "adapter_for_device",
            side_effect=lambda d: HikvisionAdapter(d, transport=httpx.MockTransport(handler)),
        ):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                client.cookies.set("access_token", token)
                client.cookies.set("csrf_token", csrf_val)
                r = await client.post(
                    f"/api/v1/devices/{lab1.id}/read-door-names",
                    headers={"X-CSRF-Token": csrf_val},
                )
                assert r.status_code == 200
                data = r.json()
                assert data["ok"] is True and data["doors_read"] == 2
                assert all(m == "GET" for m in methods_seen)

                r_doors = await client.get("/doors")
                assert r_doors.status_code == 200
                assert "LAB_DOOR_1_RAW" in r_doors.text
    finally:
        app.dependency_overrides.pop(get_db, None)

    await db.execute(delete(AuditLog).where(AuditLog.actor == admin_user.username))
    await db.delete(admin_user)
    await db.execute(delete(Device).where(Device.host.in_(hosts)))
    await db.commit()


async def test_ui_pages_render_areas_door_labels_and_auth_error(db, synthetic_catalog):
    from app.core.database import get_db
    from app.core.security import create_access_token, hash_password
    from app.main import app
    from app.models.user import User

    hosts = [d["host"] for d in synthetic_catalog.DEFAULT_DEVICES]
    await device_service.seed_default_devices(db)
    await db.execute(delete(AccessGroupDoor))
    await db.execute(delete(AccessGroupMember))
    await db.execute(delete(AccessGroup))
    await access_group_service.seed_standard_access_groups(db, only_if_empty=True)
    await db.flush()

    lab1 = (await db.execute(select(Device).where(Device.host == "10.0.1.11"))).scalar_one()
    device_service.mark_device_auth_error(lab1)
    await db.flush()

    admin_user = User(username=f"adm_{_uid()}", password_hash=hash_password("pw"), role="ADMIN", is_active=True)
    db.add(admin_user)
    await db.flush()
    token = create_access_token(data={"sub": admin_user.username, "role": "ADMIN"})

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            client.cookies.set("access_token", token)
            r_dev = await client.get("/devices")
            assert r_dev.status_code == 200
            assert "1. Lab &amp; QA (LAB)" in r_dev.text
            assert "R.LAB.1" in r_dev.text
            assert "Lỗi 401" in r_dev.text

            r_doors = await client.get("/doors")
            assert r_doors.status_code == 200
            assert "R.LAB.3" in r_doors.text
            assert "1003" in r_doors.text

            r_ag = await client.get("/access-groups")
            assert r_ag.status_code == 200
            assert "Lab Entrance" in r_ag.text
            assert "Tổng: 6 nhóm" in r_ag.text

            r_ag_new = await client.get("/access-groups/new")
            assert r_ag_new.status_code == 200
            assert "R.WH1.F1.5" in r_ag_new.text
    finally:
        app.dependency_overrides.pop(get_db, None)

    await db.execute(delete(AccessGroupDoor))
    await db.execute(delete(AccessGroupMember))
    await db.execute(delete(AccessGroup))
    await db.delete(admin_user)
    await db.execute(delete(Device).where(Device.host.in_(hosts)))
    await db.flush()

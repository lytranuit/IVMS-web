"""Regression tests for:
1. Online card reader filtering in HikvisionAdapter.push_user_fingerprint() via AcsWorkStatus
2. Accurate Hikvision ISAPI major 5 / minor 6 (CARD_NO_RIGHT) & minor 39 (COMPARE_FAIL) classification
3. Windows autostart scripts (enable-autostart / disable-autostart) & SYSTEM TEMP hardening in start-native.ps1
"""

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import delete, select

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.main import _ensure_safe_tempdir
from app.models.access_event import AccessEvent
from app.models.device import Device
from app.services import event_service, sql_server_service

PROJECT_ROOT = Path(__file__).resolve().parent.parent


# -------------------- 1. push_user_fingerprint online reader filtering --------------------


@pytest.mark.asyncio
async def test_push_user_fingerprint_filters_offline_readers_using_acs_work_status():
    """On a 4-door controller (DS-K2604T) where AcsWorkStatus reports online readers [1,3,5,7],
    push_user_fingerprint must filter [1..8] down to [1,3,5,7] and cache AcsWorkStatus.
    """
    calls: list[dict] = []
    sent_reader_lists: list[list[int]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": request.method, "path": path})
        if path == "/ISAPI/AccessControl/FingerPrintCfg/capabilities":
            return httpx.Response(200, json={
                "FingerPrintCfg": {
                    "enableCardReader": {"@min": 1, "@max": 8},
                    "fingerPrintID": {"@min": 1, "@max": 10},
                    "fingerType": {"@opt": "normalFP,hijackFP"},
                    "isSupportSetUp": True,
                }
            })
        if path == "/ISAPI/AccessControl/AcsWorkStatus":
            return httpx.Response(200, json={
                "AcsWorkStatus": {
                    "doorLockStatus": [0, 0, 0, 0],
                    "magneticStatus": [0, 0, 0, 0],
                    "doorStatus": [4, 4, 4, 4],
                    "cardReaderOnlineStatus": [1, 3, 5, 7],
                }
            })
        if path == "/ISAPI/AccessControl/FingerPrint/SetUp":
            cfg = json.loads(body)["FingerPrintCfg"]
            readers = cfg["enableCardReader"]
            sent_reader_lists.append(readers)
            return httpx.Response(200, json={
                "FingerPrintStatus": {
                    "StatusList": [
                        {"id": r, "cardReaderRecvStatus": 1, "errorMsg": "ok"}
                        for r in readers
                    ],
                    "totalStatus": 1,
                }
            })
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter = HikvisionAdapter(
        {"host": "192.0.2.150", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    # First push: all 4 doors [1..8] -> filtered to online [1, 3, 5, 7]
    r1 = await adapter.push_user_fingerprint(
        "EMP0100", 1, "TPL_ONE", card_reader_nos=[1, 2, 3, 4, 5, 6, 7, 8]
    )
    assert r1["ok"] is True
    assert sent_reader_lists[0] == [1, 3, 5, 7]

    # Second push: doors 3 & 4 [5, 6, 7, 8] -> filtered to [5, 7], reusing cached AcsWorkStatus
    r2 = await adapter.push_user_fingerprint(
        "EMP0100", 2, "TPL_TWO", card_reader_nos=[5, 6, 7, 8]
    )
    assert r2["ok"] is True
    assert sent_reader_lists[1] == [5, 7]

    acs_calls = [c for c in calls if c["path"] == "/ISAPI/AccessControl/AcsWorkStatus"]
    assert len(acs_calls) == 1


@pytest.mark.asyncio
async def test_push_user_fingerprint_keeps_door_readers_when_door_has_no_online_reader():
    """If AcsWorkStatus shows Door 3 readers (5,6) are both offline (only [1,3,7] online),
    keep [5,6] for Door 3 so push_user_fingerprint still attempts it and reports Door 3 failure.
    """
    sent_reader_lists: list[list[int]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = request.content.decode("utf-8", errors="replace") if request.content else ""
        if path == "/ISAPI/AccessControl/FingerPrintCfg/capabilities":
            return httpx.Response(200, json={
                "FingerPrintCfg": {
                    "enableCardReader": {"@min": 1, "@max": 8},
                    "fingerPrintID": {"@min": 1, "@max": 10},
                    "fingerType": {"@opt": "normalFP"},
                    "isSupportSetUp": True,
                }
            })
        if path == "/ISAPI/AccessControl/AcsWorkStatus":
            # Bitmap format: R1=1, R2=0, R3=1, R4=0, R5=0, R6=0, R7=1, R8=0
            return httpx.Response(200, json={
                "AcsWorkStatus": {
                    "cardReaderOnlineStatus": [1, 0, 1, 0, 0, 0, 1, 0],
                }
            })
        if path == "/ISAPI/AccessControl/FingerPrint/SetUp":
            cfg = json.loads(body)["FingerPrintCfg"]
            sent_reader_lists.append(cfg["enableCardReader"])
            return httpx.Response(200, json={
                "FingerPrintStatus": {
                    "StatusList": [
                        {"id": 1, "cardReaderRecvStatus": 1, "errorMsg": "ok"},
                        {"id": 5, "cardReaderRecvStatus": 4, "errorMsg": "offline"},
                        {"id": 6, "cardReaderRecvStatus": 4, "errorMsg": "offline"},
                    ],
                    "totalStatus": 0,
                }
            })
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter = HikvisionAdapter(
        {"host": "192.0.2.151", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    res = await adapter.push_user_fingerprint(
        "EMP0101", 1, "TPL_THREE", card_reader_nos=[1, 2, 5, 6]
    )
    assert sent_reader_lists[0] == [1, 5, 6]
    assert res["ok"] is False
    assert "Cửa 3" in res["message"]


# -------------------- 2. Hikvision ISAPI major 5 / minor 6 & minor 39 classification --------------------


def test_hikvision_minor_6_and_minor_39_classification():
    """Verify Hikvision ISAPI minor 6 (MINOR_CARD_NO_RIGHT) is ACCESS_DENIED (NOT ACCESS_GRANTED!),
    minor 39 is ACCESS_DENIED, minor 38 is ACCESS_GRANTED, and non-5 major events remain EVENT.
    """
    assert event_service.event_kind(5, 6) == "ACCESS_DENIED"
    assert "không có quyền" in event_service.label_for(5, 6).lower()

    assert event_service.event_kind(5, 39) == "ACCESS_DENIED"
    assert "vân tay" in event_service.label_for(5, 39).lower()

    assert event_service.event_kind(5, 38) == "ACCESS_GRANTED"
    assert event_service.event_kind(5, 1) == "ACCESS_GRANTED"
    assert event_service.event_kind(5, 2) == "ACCESS_GRANTED"
    assert event_service.event_kind(5, 75) == "ACCESS_GRANTED"

    for denied_minor in (3, 4, 5, 6, 7, 8, 9, 39, 41, 49, 76):
        assert event_service.event_kind(5, denied_minor) == "ACCESS_DENIED", f"minor {denied_minor}"

    # Non-access-control major events must never be classified as ACCESS_GRANTED or ACCESS_DENIED
    assert event_service.event_kind(3, 6) == "EVENT"
    assert event_service.event_kind(1, 1) == "EVENT"
    assert event_service.event_kind(2, 38) == "EVENT"


@pytest.mark.asyncio
async def test_minor_6_ingested_as_denied_and_excluded_from_sql_valid_auth(db):
    """Ingesting a major 5 / minor 6 event stores ACCESS_DENIED and excludes it from
    SQL Server sync when only_valid_auth=True.
    """
    uid = uuid.uuid4().hex[:8]
    dev = Device(
        name=f"EvtDev-{uid}",
        host=f"192.0.2.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        use_https=False,
        door_count=4,
        serial=f"SNEV{uid}",
    )
    db.add(dev)
    await db.flush()

    try:
        ev_denied = await event_service.ingest_raw_event_record(
            db,
            dev,
            {
                "serialNo": 990001,
                "time": "2026-12-21T13:51:06+07:00",
                "major": 5,
                "minor": 6,
                "doorNo": 3,
                "employeeNoString": "EMP_TEST_06",
            },
        )
        ev_granted = await event_service.ingest_raw_event_record(
            db,
            dev,
            {
                "serialNo": 990002,
                "time": "2026-12-21T13:51:20+07:00",
                "major": 5,
                "minor": 38,
                "doorNo": 3,
                "employeeNoString": "EMP_TEST_38",
            },
        )
        assert ev_denied is not None
        assert ev_denied.event_type == "ACCESS_DENIED"
        assert "không có quyền" in (ev_denied.event_label or "").lower()

        assert ev_granted is not None
        assert ev_granted.event_type == "ACCESS_GRANTED"

        conds = sql_server_service._unsynced_filter(only_valid_auth=True)
        rows = (
            await db.execute(
                select(AccessEvent).where(AccessEvent.device_id == dev.id, *conds)
            )
        ).scalars().all()
        synced_emps = {r.employee_no for r in rows}
        assert "EMP_TEST_38" in synced_emps
        assert "EMP_TEST_06" not in synced_emps
    finally:
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
        await db.delete(dev)
        await db.commit()


# -------------------- 3. Windows Autostart scripts & SYSTEM TEMP hardening --------------------


def test_autostart_scripts_exist_and_have_valid_configuration():
    """Verify enable-autostart / disable-autostart scripts and start-native.ps1 SYSTEM temp handling."""
    enable_ps1 = (PROJECT_ROOT / "enable-autostart.ps1").read_text(encoding="utf-8")
    enable_bat = (PROJECT_ROOT / "enable-autostart.bat").read_text(encoding="utf-8")
    disable_ps1 = (PROJECT_ROOT / "disable-autostart.ps1").read_text(encoding="utf-8")
    disable_bat = (PROJECT_ROOT / "disable-autostart.bat").read_text(encoding="utf-8")
    start_ps1 = (PROJECT_ROOT / "start-native.ps1").read_text(encoding="utf-8")

    # enable-autostart.ps1 requirements
    assert 'iVMS-Web-AutoStart' in enable_ps1
    assert '-AtStartup' in enable_ps1
    assert 'PT15S' in enable_ps1
    assert '-AtLogOn' in enable_ps1
    assert 'NT AUTHORITY\\SYSTEM' in enable_ps1
    assert '-RunLevel Highest' in enable_ps1
    assert '-AllowStartIfOnBatteries' in enable_ps1
    assert '-DontStopIfGoingOnBatteries' in enable_ps1
    assert '-StartWhenAvailable' in enable_ps1
    assert 'New-TimeSpan -Seconds 0' in enable_ps1
    assert '-MultipleInstances IgnoreNew' in enable_ps1
    assert '-WindowStyle Hidden' in enable_ps1
    assert '-Verb RunAs' in enable_ps1
    assert 'start-native.ps1' in enable_ps1

    # enable-autostart.bat wrapper
    assert 'enable-autostart.ps1' in enable_bat
    assert '-ExecutionPolicy Bypass' in enable_bat

    # disable-autostart.ps1 & .bat
    assert 'iVMS-Web-AutoStart' in disable_ps1
    assert 'Unregister-ScheduledTask' in disable_ps1
    assert '-Verb RunAs' in disable_ps1
    assert 'disable-autostart.ps1' in disable_bat

    # start-native.ps1 SYSTEM TEMP/TMP hardening & port listener guard
    assert 'S-1-5-18' in start_ps1
    assert 'systemprofile' in start_ps1
    assert 'Join-Path $LogDir "tmp"' in start_ps1
    assert 'Test-WritableDir' in start_ps1
    assert 'Get-NetTCPConnection -LocalPort $BindPort -State Listen' in start_ps1


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell AST parser check is Windows-only")
def test_powershell_scripts_parse_without_syntax_errors():
    """Validate start-native.ps1, enable-autostart.ps1, and disable-autostart.ps1 with PowerShell AST parser."""
    scripts = [
        PROJECT_ROOT / "start-native.ps1",
        PROJECT_ROOT / "enable-autostart.ps1",
        PROJECT_ROOT / "disable-autostart.ps1",
    ]
    ps_check = (
        "$files = @(" + ",".join(f"'{str(p)}'" for p in scripts) + "); "
        "$allErrors = @(); "
        "foreach ($f in $files) { "
        "  $tokens = $null; $errs = $null; "
        "  [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$errs); "
        "  if ($errs -and $errs.Count -gt 0) { "
        "    foreach ($e in $errs) { $allErrors += ($f + ': ' + $e.Message) } "
        "  } "
        "}; "
        "if ($allErrors.Count -gt 0) { Write-Error ($allErrors -join '; '); exit 1 }"
    )
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_check],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert res.returncode == 0, f"PowerShell syntax errors: {res.stderr} {res.stdout}"


def test_ensure_safe_tempdir_avoids_systemprofile(monkeypatch):
    """When running under NT AUTHORITY\\SYSTEM (TEMP under systemprofile), _ensure_safe_tempdir
    must redirect TEMP/TMP to a persistent directory (logs/tmp) outside systemprofile.
    """
    monkeypatch.setenv("TEMP", r"C:\Windows\system32\config\systemprofile\AppData\Local\Temp")
    monkeypatch.setenv("TMP", r"C:\Windows\system32\config\systemprofile\AppData\Local\Temp")
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Windows\system32\config\systemprofile\AppData\Local")

    chosen = _ensure_safe_tempdir()
    assert "systemprofile" not in chosen.lower()
    assert chosen.lower().endswith(os.path.join("logs", "tmp").lower())
    assert os.path.isdir(chosen)

"""Tests for Item 23:
1. Per-person error details in Apply progress job + recent_failures in Applying Status + early-abort group status fix
2. HikvisionAdapter Digest Nonce reuse & safe retry (without weakening 401 Circuit Breaker) + busy-applying yield
3. Scoped group Apply All optimization (preserves UNION door rights & revokes stale doors without pushing unrelated groups)
"""

from __future__ import annotations

import asyncio
import re
import uuid
from contextlib import asynccontextmanager

import httpx
import pytest
from sqlalchemy import delete

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.person import PersonFingerprint
from app.models.person_sync_log import PersonSyncLog
from app.models.user import User
from app.services import (
    access_group_service,
    apply_job_service,
    device_service,
    person_service,
    poller,
)

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _make_user(db, role: str = "ADMIN") -> User:
    u = User(
        username=f"i23_{role.lower()}_{_uid()}",
        password_hash=hash_password("Passw0rd!"),
        role=role,
        is_active=True,
    )
    db.add(u)
    await db.flush()
    return u


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token({'sub': user.username})}"}


def _cookie_headers(user: User) -> dict[str, str]:
    return {"access_token": create_access_token({"sub": user.username})}


# ============================================================================
# 1. HikvisionAdapter Digest Nonce Caching, Retry & Strict 401 Circuit Breaker
# ============================================================================

async def test_single_write_wrong_password_trips_circuit_breaker_without_retry(monkeypatch):
    """First-time auth failure (_has_authenticated_ok=False, non-stale) MUST NOT retry."""
    ad = HikvisionAdapter({"host": "192.0.2.21", "port": 80, "username": "admin", "password": "wrong"})
    ad._nonce_retry_delay = 0.0
    exchanges: list[tuple[str, bytes, str]] = []

    async def fake_exchange(method, path, body_bytes, headers, timeout):
        auth = (headers or {}).get("Authorization", "")
        exchanges.append((method, body_bytes, auth))
        if not auth:
            return 401, {"www-authenticate": 'Digest realm="DS-K2604T", qop="auth", nonce="n1"'}, b"Unauthorized"
        # Wrong password -> non-stale 401
        return 401, {"www-authenticate": 'Digest realm="DS-K2604T", qop="auth", nonce="n2"'}, b"Invalid Credentials"

    monkeypatch.setattr(ad, "_raw_http_exchange", fake_exchange)

    st, txt = await ad._request_single_write("PUT", "/ISAPI/AccessControl/UserInfo/Modify?format=json", b'{"a":1}', {}, 5.0)
    assert st == 401
    assert ad.auth_failed is True
    assert ad._has_authenticated_ok is False
    # Exactly 1 empty probe + 1 authenticated attempt (0 retries!)
    assert len(exchanges) == 2
    assert exchanges[0][2] == ""
    assert exchanges[1][2].startswith("Digest ")

    # Subsequent _request must short-circuit with 0 network calls
    st2, txt2 = await ad._request("PUT", "/ISAPI/AccessControl/UserInfo/Modify?format=json", content={"a": 2})
    assert st2 == 401
    assert "circuit breaker" in txt2.lower()
    assert len(exchanges) == 2


async def test_single_write_reuses_cached_nonce_and_recovers_from_evicted_nonce(monkeypatch):
    """After first auth succeeds, reuse cached challenge (1 TCP write, nc increments) and recover on 401 nonce eviction."""
    ad = HikvisionAdapter({"host": "192.0.2.22", "port": 80, "username": "admin", "password": "good"})
    ad._nonce_retry_delay = 0.0
    valid_nonces = {"nonce_A"}
    exchanges: list[dict] = []

    async def fake_exchange(method, path, body_bytes, headers, timeout):
        auth = (headers or {}).get("Authorization", "")
        m_nonce = re.search(r'nonce="([^"]+)"', auth)
        m_nc = re.search(r'nc=([0-9a-fA-F]+)', auth)
        nonce_val = m_nonce.group(1) if m_nonce else ""
        nc_val = m_nc.group(1) if m_nc else ""
        exchanges.append({"auth": bool(auth), "nonce": nonce_val, "nc": nc_val, "body_len": len(body_bytes)})

        if not auth:
            fresh = sorted(valid_nonces)[-1]
            return 401, {"www-authenticate": f'Digest realm="DS", qop="auth", nonce="{fresh}"'}, b"Challenge"
        if nonce_val in valid_nonces:
            return 200, {}, b'{"statusCode":1,"statusString":"OK"}'
        # Nonce was evicted from uIP/0.9 table -> return 401 with fresh challenge header
        fresh = sorted(valid_nonces)[-1]
        return 401, {"www-authenticate": f'Digest realm="DS", qop="auth", nonce="{fresh}"'}, b"Nonce expired"

    monkeypatch.setattr(ad, "_raw_http_exchange", fake_exchange)

    # Call 1: no cache yet -> 1 probe + 1 auth (2 TCP exchanges), caches nonce_A
    st1, _ = await ad._request_single_write("PUT", "/test", b'{"i":1}', {}, 5.0)
    assert st1 == 200
    assert ad.auth_failed is False
    assert ad._has_authenticated_ok is True
    assert ad._cached_challenge is not None and ad._cached_challenge["nonce"] == "nonce_A"
    assert ad._digest_nc == 1
    assert len(exchanges) == 2

    # Call 2: reuses cached nonce_A in a SINGLE TCP write with nc=00000002!
    exchanges.clear()
    st2, _ = await ad._request_single_write("PUT", "/test", b'{"i":2}', {}, 5.0)
    assert st2 == 200
    assert len(exchanges) == 1
    assert exchanges[0]["nonce"] == "nonce_A"
    assert exchanges[0]["nc"] == "00000002"
    assert exchanges[0]["body_len"] > 0

    # Call 3: simulate uIP/0.9 rotating its nonce table (nonce_A evicted, nonce_B active)
    valid_nonces.clear()
    valid_nonces.add("nonce_B")
    exchanges.clear()
    st3, _ = await ad._request_single_write("PUT", "/test", b'{"i":3}', {}, 5.0)
    assert st3 == 200
    assert ad.auth_failed is False
    assert ad._cached_challenge is not None and ad._cached_challenge["nonce"] == "nonce_B"
    assert ad._digest_nc == 1
    # 1 failed cached attempt (nonce_A) + 1 immediate retry with nonce_B from 401 WWW-Authenticate header (no empty probe!)
    assert len(exchanges) == 2
    assert exchanges[0]["nonce"] == "nonce_A"
    assert exchanges[1]["nonce"] == "nonce_B" and exchanges[1]["nc"] == "00000001"

    # Call 4: persistent 401 even after fresh nonces -> trips circuit breaker after bounded retries
    valid_nonces.clear()
    valid_nonces.add("nonce_C")

    async def always_401(method, path, body_bytes, headers, timeout):
        exchanges.append({"always_401": True, "has_auth": bool((headers or {}).get("Authorization"))})
        return 401, {"www-authenticate": 'Digest realm="DS", qop="auth", nonce="nonce_dead"'}, b"Still 401"

    monkeypatch.setattr(ad, "_raw_http_exchange", always_401)
    exchanges.clear()
    st4, _ = await ad._request_single_write("PUT", "/test", b'{"i":4}', {}, 5.0)
    assert st4 == 401
    assert ad.auth_failed is True
    # 1 cached attempt + max 2 fresh-nonce retries = 3 total (never hits 5 lockout limit)
    assert len(exchanges) == 3


async def test_httpx_request_nonce_retry_vs_wrong_password():
    """httpx branch: fail fast on first-request wrong password, retry up to 2x if already authenticated OK."""
    # 1) Wrong password on first request -> NO retry
    bad_calls = 0

    def bad_handler(req: httpx.Request) -> httpx.Response:
        nonlocal bad_calls
        bad_calls += 1
        return httpx.Response(401, headers={"WWW-Authenticate": 'Digest realm="DS", qop="auth", nonce="bad1"'}, text="Unauthorized")

    ad_bad = HikvisionAdapter(
        {"host": "192.0.2.23", "port": 80, "username": "admin", "password": "wrong"},
        transport=httpx.MockTransport(bad_handler),
    )
    ad_bad._nonce_retry_delay = 0.0
    st_b, _ = await ad_bad._request("GET", "/ISAPI/System/deviceInfo")
    assert st_b == 401
    assert ad_bad.auth_failed is True
    # httpx.DigestAuth sends 1 probe + 1 auth attempt = 2 raw requests; ZERO extra retries from our loop
    assert bad_calls == 2

    # 2) Already authenticated OK -> transient 401 nonce eviction recovers cleanly
    phase = {"step": 0}

    def transient_handler(req: httpx.Request) -> httpx.Response:
        auth = req.headers.get("Authorization", "")
        if not auth:
            return httpx.Response(401, headers={"WWW-Authenticate": 'Digest realm="DS", qop="auth", nonce="ok1"'}, text="Challenge")
        phase["step"] += 1
        if phase["step"] == 1:
            return httpx.Response(200, text="OK-1")
        if phase["step"] == 2:
            # Simulate nonce evicted right after auth succeeded before
            return httpx.Response(401, headers={"WWW-Authenticate": 'Digest realm="DS", qop="auth", nonce="ok2"'}, text="Evicted")
        return httpx.Response(200, text="OK-recovered")

    ad_ok = HikvisionAdapter(
        {"host": "192.0.2.24", "port": 80, "username": "admin", "password": "good"},
        transport=httpx.MockTransport(transient_handler),
    )
    ad_ok._nonce_retry_delay = 0.0
    st1, t1 = await ad_ok._request("GET", "/ISAPI/System/deviceInfo")
    assert st1 == 200 and t1 == "OK-1"
    assert ad_ok._has_authenticated_ok is True

    st2, t2 = await ad_ok._request("GET", "/ISAPI/AccessControl/AcsWorkStatus")
    assert st2 == 200 and t2 == "OK-recovered"
    assert ad_ok.auth_failed is False


# ============================================================================
# 2. Busy-Applying Yielding in Poller and /doors
# ============================================================================

async def test_poller_and_doors_yield_when_device_busy_applying(db, monkeypatch):
    dev = Device(
        name=f"BusyAC-{_uid()}",
        host=f"10.23.1.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        door_count=4,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.flush()

    isapi_calls: list[tuple[int, str]] = []

    class _CountingAdapter:
        auth_failed = False

        def __init__(self, dev_id: int):
            self.dev_id = dev_id

        async def get_door_statuses(self, door_count=None, timeout=4.0):
            isapi_calls.append((self.dev_id, "get_door_statuses"))
            return {
                "ok": True,
                "supported": True,
                "auth_error": False,
                "doors": [{"door_no": 1, "lock_state": "locked", "magnetic_state": "closed", "mode_state": "normal", "reader_online": True, "is_alarm": False}],
                "message": "OK",
                "meta": {},
            }

        async def get_health(self):
            isapi_calls.append((self.dev_id, "get_health"))
            return {"online": True, "message": "OK"}

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _CountingAdapter(d.id))

    try:
        # First read populates door status cache
        r_idle = await device_service.get_device_door_statuses(dev)
        assert r_idle["ok"] is True and r_idle.get("busy_applying") is not True
        assert len(r_idle["doors"]) == 1
        assert isapi_calls == [(dev.id, "get_door_statuses")]
        isapi_calls.clear()

        # Acquire device Apply lock -> all background readers must yield cleanly!
        lock = access_group_service._get_device_lock(dev)
        async with lock:
            assert access_group_service.is_device_busy_applying(dev) is True
            assert access_group_service.is_device_busy_applying(dev.host) is True

            # 1) /doors live status yields and returns cached doors with 0 ISAPI calls
            r_busy = await device_service.get_device_door_statuses(dev)
            assert r_busy["ok"] is True
            assert r_busy["skipped"] is True
            assert r_busy["busy_applying"] is True
            assert len(r_busy["doors"]) == 1  # preserved cached doors!
            assert not any(did == dev.id for did, _ in isapi_calls)

            # 2) check_all_devices(skip_busy_applying=True) skips busy device with 0 ISAPI calls
            probes = await device_service.check_all_devices(db, update=False, skip_busy_applying=True)
            mine = next(p for p in probes if p["id"] == dev.id)
            assert mine["skipped"] is True and mine["busy_applying"] is True and mine["online"] is True
            assert not any(did == dev.id for did, _ in isapi_calls)

            # 3) run_fast_poll_once yields busy device with 0 sync calls
            @asynccontextmanager
            async def _sf():
                yield db

            monkeypatch.setattr(poller, "async_session_factory", _sf)
            fp_res = await poller.run_fast_poll_once(device_ids=[dev.id])
            assert dev.id not in fp_res["device_ids"]
            assert fp_res["polled"] == 0

        assert access_group_service.is_device_busy_applying(dev) is False
    finally:
        device_service._LAST_DOOR_STATUS_CACHE.pop(dev.id, None)
        await db.delete(dev)
        await db.commit()


# ============================================================================
# 3. Scoped Group Apply All (UNION preserved + Stale Revoke + Unrelated Skipped)
# ============================================================================

async def test_scoped_apply_all_pushes_only_selected_group_preserves_union_and_revokes_stale(db, monkeypatch):
    dev = Device(
        name=f"ScopeAC-{_uid()}",
        host=f"10.23.2.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        door_count=4,
        supports_face=False,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.flush()

    p_g1_only_a = await person_service.create_person(db, {"employee_no": f"SG1A_{_uid()}", "full_name": "G1 Only Alpha"})
    p_g1_only_b = await person_service.create_person(db, {"employee_no": f"SG1B_{_uid()}", "full_name": "G1 Only Beta"})
    p_both = await person_service.create_person(db, {"employee_no": f"SGB_{_uid()}", "full_name": "In Both Groups"})
    p_g2_only = await person_service.create_person(db, {"employee_no": f"SG2_{_uid()}", "full_name": "G2 Only Member"})
    p_left_g2 = await person_service.create_person(db, {"employee_no": f"SL2_{_uid()}", "full_name": "Left G2 Stays G1"})
    p_left_all = await person_service.create_person(db, {"employee_no": f"SLA_{_uid()}", "full_name": "Left All Groups"})
    await db.flush()

    # Group 1 (doors 1,2): p_g1_only_a, p_g1_only_b, p_both, p_left_g2
    g1 = await access_group_service.create_group(db, {
        "name": f"ScopeGrp1-{_uid()}",
        "doors": [{"device_id": dev.id, "door_no": 1}, {"device_id": dev.id, "door_no": 2}],
        "member_ids": [p_g1_only_a.id, p_g1_only_b.id, p_both.id, p_left_g2.id],
    })
    # Group 2 (doors 3,4): p_both, p_g2_only (p_left_g2 and p_left_all were removed!)
    g2 = await access_group_service.create_group(db, {
        "name": f"ScopeGrp2-{_uid()}",
        "doors": [{"device_id": dev.id, "door_no": 3}, {"device_id": dev.id, "door_no": 4}],
        "member_ids": [p_both.id, p_g2_only.id],
    })
    await db.flush()

    existing_hw = [
        {"employeeNo": p_g1_only_a.employee_no, "name": "G1 Only Alpha", "doorRight": "1,2"},
        {"employeeNo": p_g1_only_b.employee_no, "name": "G1 Only Beta", "doorRight": "1,2"},
        {"employeeNo": p_both.employee_no, "name": "In Both Groups", "doorRight": "1,2,3,4"},
        {"employeeNo": p_left_g2.employee_no, "name": "Left G2 Stays G1", "doorRight": "1,2,3,4"},
        {"employeeNo": p_left_all.employee_no, "name": "Left All Groups", "doorRight": "3,4"},
    ]

    calls: list[tuple] = []

    class _ScopeAdapter:
        auth_failed = False
        last_error = None

        async def fetch_persons(self):
            return list(existing_hw)

        async def update_person(self, emp, name, **kwargs):
            calls.append(("update_person", emp, kwargs.get("door_rights")))
            return True

        async def create_person(self, emp, name, **kwargs):
            calls.append(("create_person", emp, kwargs.get("door_rights")))
            return True

        async def delete_person(self, emp):
            calls.append(("delete_person", emp))
            return True

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _ScopeAdapter())

    progress_events: list[dict] = []
    try:
        res = await access_group_service.apply_groups_bulk(
            db,
            group_ids=[g2.id],
            only_changes=False,
            actor="admin",
            progress_cb=progress_events.append,
        )
        assert res["ok"] is True
        assert res["updated_count"] == 2  # p_both + p_g2_only ONLY!
        assert res["revoked_count"] == 2  # p_left_g2 (downgraded to [1,2]) + p_left_all (deleted)
        assert res["failed_count"] == 0

        # Plan total_users for dev only counted Group 2 members (2), NOT G1-only users!
        plan_ev = next(e for e in progress_events if e.get("type") == "plan_ready")
        assert plan_ev["devices"][0]["total_users"] == 2

        # G1-only untouched members had ZERO write calls!
        touched_emps = {c[1] for c in calls}
        assert p_g1_only_a.employee_no not in touched_emps
        assert p_g1_only_b.employee_no not in touched_emps

        # Shared member kept full UNION [1, 2, 3, 4]
        assert ("update_person", p_both.employee_no, [1, 2, 3, 4]) in calls
        # G2-only new member created with [3, 4]
        assert ("create_person", p_g2_only.employee_no, [3, 4]) in calls
        # Member removed from G2 but still in G1 was revoked back to [1, 2] via 1 fast Modify
        assert ("update_person", p_left_g2.employee_no, [1, 2]) in calls
        # Member removed from all groups was deleted
        assert ("delete_person", p_left_all.employee_no) in calls
    finally:
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.device_id == dev.id))
        await access_group_service.delete_group(db, g1.id)
        await access_group_service.delete_group(db, g2.id)
        for p in (p_g1_only_a, p_g1_only_b, p_both, p_g2_only, p_left_g2, p_left_all):
            await person_service.delete_person(db, p.id)
        await db.delete(dev)
        await db.commit()


# ============================================================================
# 4. Per-Person Error Details, Early Abort Group Status & Applying Status API/UI
# ============================================================================

async def test_early_abort_401_marks_partially_applied_and_streams_error_details(db, monkeypatch):
    admin = await _make_user(db, "ADMIN")
    dev = Device(
        name=f"ErrAC-{_uid()}",
        host=f"10.23.3.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        door_count=4,
        supports_face=False,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.flush()

    # 5 sorted members: E001, E002 succeed; E003 fails on fingerprint with 401 -> device breaks early; E004, E005 never run!
    tag = _uid()
    persons = []
    for idx in range(1, 6):
        p = await person_service.create_person(db, {
            "employee_no": f"E{idx:03d}_{tag}",
            "full_name": f"Worker Number {idx}",
        })
        db.add(PersonFingerprint(person_id=p.id, finger_no=1, finger_type="normalFP", template_data=f"TPL_{idx}"))
        persons.append(p)
    await db.flush()
    for p in persons:
        await db.refresh(p)

    grp = await access_group_service.create_group(db, {
        "name": f"AbortGrp-{tag}",
        "doors": [{"device_id": dev.id, "door_no": 1}],
        "member_ids": [p.id for p in persons],
    })
    await db.commit()

    fail_emp = persons[2].employee_no  # E003

    class _AbortOnThirdAdapter:
        def __init__(self):
            self.auth_failed = False
            self.last_error = None

        async def fetch_persons(self):
            return []

        async def create_person(self, emp, name, **kwargs):
            return True

        async def update_person(self, emp, name, **kwargs):
            return True

        async def push_user_fingerprint(self, emp, finger_no, template_data, card_reader_nos=None, **kwargs):
            if emp == fail_emp:
                self.auth_failed = True
                self.last_error = "HTTP 401: Unauthorized (Digest Nonce)"
                return {"ok": False, "skipped": False, "message": "HTTP 401: Unauthorized (Digest Nonce)"}
            return {"ok": True, "skipped": False, "message": "OK"}

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _AbortOnThirdAdapter())

    @asynccontextmanager
    async def _test_sf():
        yield db

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        job_init = await apply_job_service.start_apply_job(
            group_ids=[grp.id],
            only_changes=False,
            actor=admin.username,
            session_factory=_test_sf,
        )
        done = await apply_job_service.wait_for_job(job_init["job_id"], timeout=10.0)
        assert done is not None

        # MUST be partial, NEVER completed / all_applied!
        assert done["status"] == "partial"
        assert done["updated_count"] == 2
        assert done["failed_count"] == 1
        assert done["aborted_count"] == 2
        assert done["result"]["applied_ok"] == 0
        assert done["result"]["applied_partial"] == 1
        assert "Hoàn tất một phần" in done["current_step"]
        assert "Hoàn tất một phần" in done["message"]

        # Group in DB MUST be partially_applied (NOT all_applied!)
        await db.refresh(grp)
        assert grp.sync_status == access_group_service.SYNC_STATUS_PARTIALLY_APPLIED
        assert "2/5 thành công" in (grp.last_apply_message or "")
        assert "2 chưa chạy hết" in (grp.last_apply_message or "")

        # Per-person error_details streamed into job snapshot
        errs = done["error_details"]
        assert len(errs) == 1
        assert errs[0]["device_id"] == dev.id
        assert errs[0]["device_name"] == dev.name
        assert errs[0]["employee_no"] == fail_emp
        assert errs[0]["full_name"] == "Worker Number 3"
        assert errs[0]["step"] == "Vân tay"
        assert "HTTP 401" in errs[0]["message"]
        assert errs[0]["time"]

        # Danger log emitted in recent_logs with exact employee_no + full_name
        assert any(
            l["level"] == "danger" and fail_emp in l["text"] and "Worker Number 3" in l["text"] and "[Vân tay]" in l["text"]
            for l in done["recent_logs"]
        )

        # HTTP API checks: job snapshot, applying-status recent_failures, and /access-groups UI markup
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_job = await client.get(f"/api/v1/access-groups/apply-jobs/{done['job_id']}", headers=_bearer(admin))
            assert r_job.status_code == 200
            assert len(r_job.json()["error_details"]) == 1

            r_st = await client.get("/api/v1/access-groups/applying-status?limit=50", headers=_bearer(admin))
            assert r_st.status_code == 200
            st_body = r_st.json()
            rf = st_body.get("recent_failures") or []
            matching = [f for f in rf if f["employee_no"] == fail_emp]
            assert len(matching) >= 1
            assert matching[0]["full_name"] == "Worker Number 3"
            assert matching[0]["device_name"] == dev.name
            assert matching[0]["step"] == "Vân tay"
            assert "HTTP 401" in matching[0]["message"]

            r_page = await client.get("/access-groups", cookies=_cookie_headers(admin))
            assert r_page.status_code == 200
            assert "liveApplyErrorsWrap" in r_page.text
            assert "tabApplyFailures" in r_page.text
            assert "applyingFailuresRows" in r_page.text
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AuditLog).where(AuditLog.actor == admin.username))
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.device_id == dev.id))
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.action == "apply_group", PersonSyncLog.message.like(f"{grp.name}%")))
        await access_group_service.delete_group(db, grp.id)
        for p in persons:
            await person_service.delete_person(db, p.id)
        await db.delete(dev)
        await db.delete(admin)
        await db.commit()


async def test_early_abort_on_first_member_marks_apply_failed(db, monkeypatch):
    """When 0 members succeed and the first member trips 401, group must be apply_failed (not all_applied)."""
    dev = Device(
        name=f"FailAC-{_uid()}",
        host=f"10.23.4.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        door_count=4,
        supports_face=False,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.flush()

    p1 = await person_service.create_person(db, {"employee_no": f"AF1_{_uid()}", "full_name": "First Fail"})
    p2 = await person_service.create_person(db, {"employee_no": f"AF2_{_uid()}", "full_name": "Second Unprocessed"})
    grp = await access_group_service.create_group(db, {
        "name": f"AllFailGrp-{_uid()}",
        "doors": [{"device_id": dev.id, "door_no": 1}],
        "member_ids": [p1.id, p2.id],
    })
    await db.flush()

    class _FailFirstAdapter:
        def __init__(self):
            self.auth_failed = False
            self.last_error = None

        async def fetch_persons(self):
            return []

        async def create_person(self, emp, name, **kwargs):
            self.auth_failed = True
            self.last_error = "HTTP 401: Unauthorized"
            return False

        async def update_person(self, emp, name, **kwargs):
            self.auth_failed = True
            self.last_error = "HTTP 401: Unauthorized"
            return False

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _FailFirstAdapter())

    try:
        res = await access_group_service.apply_groups_bulk(db, group_ids=[grp.id], only_changes=False, actor="admin")
        assert res["ok"] is False
        assert res["applied_failed"] == 1
        assert res["aborted_count"] == 1
        await db.refresh(grp)
        assert grp.sync_status == access_group_service.SYNC_STATUS_APPLY_FAILED
        assert len(res["error_details"]) == 1
        assert "HTTP 401" in res["error_details"][0]["message"]
    finally:
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.device_id == dev.id))
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.action == "apply_group", PersonSyncLog.message.like(f"{grp.name}%")))
        await access_group_service.delete_group(db, grp.id)
        await person_service.delete_person(db, p1.id)
        await person_service.delete_person(db, p2.id)
        await db.delete(dev)
        await db.commit()

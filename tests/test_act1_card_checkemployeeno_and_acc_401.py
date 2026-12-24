"""Regression tests for:
1. A.CT.1 (DS-K1T320MFWX V3.5.2) HTTP 400 badJsonContent / errorCode 1610612759 / errorMsg checkEmployeeNo
   during CardInfo/SetUp when a cardNo is still bound to an old employeeNo (or UserInfo is missing),
   plus Access Group sync and DS-K2604T multi-door doorRight preservation.
2. DS-K1A802AMF-B (A.CC.HC / A.CC.QA / A.CC.Xuong) DigestAuth idle-nonce expiry, stale="false" 401 recovery,
   and AlertStream fresh-DigestAuth reconnect without false-positive 401 Circuit Breaker trips.
3. Backup restore clearing pooled device caches and detecting undecryptable cross-server device passwords.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
import uuid
import zipfile
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from app.adapters.device_connection_manager import (
    VERIFIED_AUTH_COOLDOWN_SCHEDULE,
    device_connection_manager,
)
from app.adapters.hikvision_adapter import (
    HikvisionAdapter,
    format_hikvision_auth_error,
    parse_hikvision_auth_error_detail,
)
from app.core.security import encrypt_secret
from app.models.device import Device
from app.services import access_group_service, backup_service, device_service
from app.services.alert_stream import AlertStreamManager

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


# ============================================================================
# 1. A.CT.1 (DS-K1T320MFWX) checkEmployeeNo (1610612759) & Card Conflict Tests
# ============================================================================


async def test_act1_set_card_reclaims_conflicting_card_on_check_employee_no_1610612759():
    """Exact reproduction of A.CT.1 (DS-K1T320MFWX V3.5.2):
    - 00000180 (NGUYEN THI HANG NGA) & 00000324 (NGUYEN TAN NAM) exist in UserInfo
    - Card 2517722854 is currently bound to 00000404; card 2520446950 is bound to 00000417
    - CardInfo/SetUp returns exact HTTP 400 errorCode=1610612759 errorMsg="checkEmployeeNo"
    - set_card() inspects CardInfo/Search (CardNoList), deletes conflicting card via CardInfo/Delete,
      re-runs CardInfo/SetUp, succeeds, and NEVER touches UserInfo/Modify.
    """
    calls: list[dict] = []
    users_on_device = {
        "00000180": {"employeeNo": "00000180", "name": "NGUYEN THI HANG NGA", "doorRight": "1"},
        "00000324": {"employeeNo": "00000324", "name": "NGUYEN TAN NAM", "doorRight": "1"},
        "00000404": {"employeeNo": "00000404", "name": "TRAN MINH NHAT", "doorRight": "1"},
        "00000417": {"employeeNo": "00000417", "name": "DANG THI HANG", "doorRight": "1"},
    }
    cards_on_device = {
        "2517722854": {"employeeNo": "00000404", "cardNo": "2517722854", "cardType": "normalCard"},
        "2520446950": {"employeeNo": "00000417", "cardNo": "2520446950", "cardType": "normalCard"},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method
        body_txt = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": method, "path": path, "body": body_txt})

        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={
                "CardInfo": {
                    "supportFunction": {"@opt": "post,delete,put,get,setUp"},
                    "CardInfoSearchCond": {"maxResults": {"@min": 1, "@max": 30}},
                    "cardType": {"@opt": "normalCard,patrolCard,hijackCard,superCard"},
                }
            })

        if method == "PUT" and path == "/ISAPI/AccessControl/CardInfo/SetUp":
            info = json.loads(body_txt)["CardInfo"]
            cno = info["cardNo"]
            emp = info["employeeNo"]
            existing = cards_on_device.get(cno)
            if emp not in users_on_device or (existing is not None and existing["employeeNo"] != emp):
                return httpx.Response(400, json={
                    "statusCode": 6,
                    "statusString": "Invalid Content",
                    "subStatusCode": "badJsonContent",
                    "errorCode": 1610612759,
                    "errorMsg": "checkEmployeeNo",
                })
            cards_on_device[cno] = dict(info)
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})

        if method == "POST" and path == "/ISAPI/AccessControl/CardInfo/Search":
            cond = json.loads(body_txt).get("CardInfoSearchCond", {})
            cno_list = [x["cardNo"] for x in cond.get("CardNoList", [])]
            matched = [cards_on_device[c] for c in cno_list if c in cards_on_device]
            return httpx.Response(200, json={
                "CardInfoSearch": {
                    "responseStatusStrg": "OK" if matched else "NO MATCH",
                    "numOfMatches": len(matched),
                    "totalMatches": len(matched),
                    "CardInfo": matched,
                }
            })

        if method == "PUT" and path == "/ISAPI/AccessControl/CardInfo/Delete":
            cond = json.loads(body_txt).get("CardInfoDelCond", {})
            for item in cond.get("CardNoList", []):
                cards_on_device.pop(item["cardNo"], None)
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})

        if method == "PUT" and path == "/ISAPI/AccessControl/UserInfo/Modify":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})

        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.35", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    # Full Access Group push flow for both employees on A.CT.1
    dev = Device(
        name="A.CT.1",
        host="192.0.2.35",
        port=80,
        username="admin",
        password="pw",
        model="DS-K1T320MFWX",
        door_count=1,
    )
    snap_180 = {
        "employee_no": "00000180",
        "full_name": "NGUYEN THI HANG NGA",
        "v_start": "2024-05-20T00:00:00",
        "v_end": "2034-05-19T23:59:59",
        "pin": None,
        "gender": "female",
        "cards": [("2517722854", "normalCard")],
        "fingerprints": [],
        "face_bytes": b"",
        "face_filename": "",
        "has_face_path": False,
    }
    snap_324 = {
        "employee_no": "00000324",
        "full_name": "NGUYEN TAN NAM",
        "v_start": "2025-09-23T00:00:00",
        "v_end": "2035-09-22T23:59:59",
        "pin": None,
        "gender": "male",
        "cards": [("2520446950", "normalCard")],
        "fingerprints": [],
        "face_bytes": b"",
        "face_filename": "",
        "has_face_path": False,
    }

    r1 = await access_group_service._push_full_snapshot_with_adapter(
        adapter, dev, snap_180, [1], {1: "1"}, "1", is_new_user=False
    )
    r2 = await access_group_service._push_full_snapshot_with_adapter(
        adapter, dev, snap_324, [1], {1: "1"}, "1", is_new_user=False
    )

    assert r1["ok"] is True and r1["failures"] == 0
    assert r2["ok"] is True and r2["failures"] == 0
    assert cards_on_device["2517722854"]["employeeNo"] == "00000180"
    assert cards_on_device["2520446950"]["employeeNo"] == "00000324"

    # Verify CardInfo/Delete was issued for both conflicting cards
    del_calls = [json.loads(c["body"]) for c in calls if c["path"] == "/ISAPI/AccessControl/CardInfo/Delete"]
    assert len(del_calls) == 2
    assert del_calls[0]["CardInfoDelCond"]["CardNoList"] == [{"cardNo": "2517722854"}]
    assert del_calls[1]["CardInfoDelCond"]["CardNoList"] == [{"cardNo": "2520446950"}]


async def test_dsk2604t_reclaim_card_preserves_multidoor_rights_never_touches_userinfo():
    """On a 4-door DS-K2604T controller, reclaiming a conflicting card (both checkEmployeeNo
    and cardNoBelongToOther) MUST NEVER call UserInfo/Modify and MUST preserve doorRight="1,2,3,4".
    """
    calls: list[dict] = []
    device_user_state = {
        "00000180": {
            "employeeNo": "00000180",
            "name": "NGUYEN THI HANG NGA",
            "doorRight": "1,2,3,4",
            "RightPlan": [
                {"doorNo": 1, "planTemplateNo": "1"},
                {"doorNo": 2, "planTemplateNo": "2"},
                {"doorNo": 3, "planTemplateNo": "1"},
                {"doorNo": 4, "planTemplateNo": "3"},
            ],
        }
    }
    cards_on_device = {
        "2517722854": {"employeeNo": "00000404", "cardNo": "2517722854", "cardType": "normalCard"},
        "2520446950": {"employeeNo": "00000417", "cardNo": "2520446950", "cardType": "normalCard"},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method
        body_txt = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": method, "path": path, "body": body_txt})

        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={
                "CardInfo": {
                    "supportFunction": {"@opt": "post,delete,put,get,setUp"},
                    "cardType": {"@opt": "normalCard,patrolCard,hijackCard,superCard"},
                    "checkCardNo": "true,false",
                    "checkEmployeeNo": "true,false",
                }
            })
        if method == "PUT" and path == "/ISAPI/AccessControl/CardInfo/SetUp":
            info = json.loads(body_txt)["CardInfo"]
            cno, emp = info["cardNo"], info["employeeNo"]
            existing = cards_on_device.get(cno)
            if existing and existing["employeeNo"] != emp:
                if cno == "2517722854":
                    return httpx.Response(400, json={"statusCode": 6, "subStatusCode": "cardNoBelongToOther"})
                return httpx.Response(400, json={
                    "statusCode": 6,
                    "subStatusCode": "badJsonContent",
                    "errorCode": 1610612759,
                    "errorMsg": "checkEmployeeNo",
                })
            cards_on_device[cno] = dict(info)
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if method == "POST" and path == "/ISAPI/AccessControl/CardInfo/Search":
            cond = json.loads(body_txt).get("CardInfoSearchCond", {})
            cno_list = [x["cardNo"] for x in cond.get("CardNoList", [])]
            matched = [cards_on_device[c] for c in cno_list if c in cards_on_device]
            return httpx.Response(200, json={"CardInfoSearch": {"responseStatusStrg": "OK", "CardInfo": matched}})
        if method == "PUT" and path == "/ISAPI/AccessControl/CardInfo/Delete":
            for item in json.loads(body_txt)["CardInfoDelCond"].get("CardNoList", []):
                cards_on_device.pop(item["cardNo"], None)
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if path == "/ISAPI/AccessControl/UserInfo/Modify":
            payload = json.loads(body_txt)["UserInfo"]
            device_user_state[payload["employeeNo"]] = payload
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.45", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok1 = await adapter.set_card(
        "00000180", "2517722854", "normalCard",
        door_rights=[1, 2, 3, 4], right_plan={1: "1", 2: "2", 3: "1", 4: "3"},
    )
    ok2 = await adapter.set_card(
        "00000180", "2520446950", "normalCard",
        door_rights=[1, 2, 3, 4], right_plan={1: "1", 2: "2", 3: "1", 4: "3"},
    )
    assert ok1 is True and ok2 is True
    assert cards_on_device["2517722854"]["employeeNo"] == "00000180"
    assert cards_on_device["2520446950"]["employeeNo"] == "00000180"
    # UserInfo/Modify and UserInfo/Record were NEVER called
    assert not any("/UserInfo/" in c["path"] for c in calls)
    assert device_user_state["00000180"]["doorRight"] == "1,2,3,4"
    assert len(device_user_state["00000180"]["RightPlan"]) == 4


async def test_set_card_check_employee_no_creates_missing_userinfo_with_full_multidoor_rights():
    """When checkEmployeeNo (1610612759) occurs because target UserInfo is absent on device,
    set_card() verifies via UserInfo/Search, creates UserInfo with full door_rights & RightPlan,
    and then retries CardInfo/SetUp cleanly.
    """
    users: dict[str, dict] = {}
    cards: dict[str, dict] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method
        body_txt = request.content.decode("utf-8", errors="replace") if request.content else ""

        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={
                "CardInfo": {
                    "supportFunction": {"@opt": "post,delete,put,get,setUp"},
                    "cardType": {"@opt": "normalCard,dismissingCard"},
                }
            })
        if method == "PUT" and path == "/ISAPI/AccessControl/CardInfo/SetUp":
            info = json.loads(body_txt)["CardInfo"]
            if info["employeeNo"] not in users:
                return httpx.Response(400, json={
                    "statusCode": 6,
                    "subStatusCode": "badJsonContent",
                    "errorCode": 1610612759,
                    "errorMsg": "checkEmployeeNo",
                })
            cards[info["cardNo"]] = info
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if method == "POST" and path == "/ISAPI/AccessControl/CardInfo/Search":
            return httpx.Response(200, json={"CardInfoSearch": {"responseStatusStrg": "NO MATCH", "CardInfo": []}})
        if method == "POST" and path == "/ISAPI/AccessControl/UserInfo/Search":
            emp = json.loads(body_txt)["UserInfoSearchCond"]["EmployeeNoList"][0]["employeeNo"]
            matched = [users[emp]] if emp in users else []
            return httpx.Response(200, json={"UserInfoSearch": {"responseStatusStrg": "OK" if matched else "NO MATCH", "UserInfo": matched}})
        if method == "POST" and path == "/ISAPI/AccessControl/UserInfo/Record":
            u = json.loads(body_txt)["UserInfo"]
            users[u["employeeNo"]] = u
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.46", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok = await adapter.set_card(
        "00000999",
        "2599999999",
        card_type="patrolCard",  # unsupported on this device -> should normalize to normalCard
        full_name="Missing User",
        door_rights=[1, 2, 3, 4],
        right_plan={1: "1", 2: "2", 3: "1", 4: "4"},
        pin="1234",
        gender="female",
    )
    assert ok is True
    assert users["00000999"]["doorRight"] == "1,2,3,4"
    assert users["00000999"]["RightPlan"] == [
        {"doorNo": 1, "planTemplateNo": "1"},
        {"doorNo": 2, "planTemplateNo": "2"},
        {"doorNo": 3, "planTemplateNo": "1"},
        {"doorNo": 4, "planTemplateNo": "4"},
    ]
    assert cards["2599999999"]["employeeNo"] == "00000999"
    assert cards["2599999999"]["cardType"] == "normalCard"


# ============================================================================
# 2. DS-K1A802AMF-B Stale Nonce (stale="false") & AlertStream 401 Recovery
# ============================================================================


async def test_alert_stream_uses_fresh_digest_on_reconnect_and_recovers_from_transient_401():
    """Simulate DS-K1A802AMF-B (A.CC.HC/QA/Xuong):
    1) Stream #1 connects OK (HTTP 200) and then drops (simulating 300s ReadTimeout).
    2) Reconnect #2 receives a fresh DigestAuth (no stale Authorization header from #1) AND
       simulates a single transient HTTP 401 with stale="false".
    3) Because stream already authenticated OK before, AlertStream retries ONCE with a fresh
       DigestAuth and recovers to connected WITHOUT tripping the 401 Circuit Breaker!
    """
    mgr = AlertStreamManager()
    mgr._auth_retry_delay = 0.0
    tripped: list[int] = []

    async def fake_trip(device_id: int) -> None:
        tripped.append(device_id)

    mgr._trip_auth_error = fake_trip  # type: ignore[method-assign]

    stop_event = asyncio.Event()
    phase = {"conn_idx": 0, "first_req_had_auth_per_conn": []}

    def make_transport():
        conn_num = phase["conn_idx"]
        phase["conn_idx"] += 1
        seen_in_conn = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            has_auth = "authorization" in {k.lower() for k in request.headers.keys()}
            if seen_in_conn["n"] == 0:
                phase["first_req_had_auth_per_conn"].append(has_auth)
            seen_in_conn["n"] += 1

            # Connection 0: normal challenge -> 200 OK -> immediate EOF (simulates timeout/drop)
            if conn_num == 0:
                if not has_auth:
                    return httpx.Response(
                        401,
                        headers={"WWW-Authenticate": 'Digest qop="auth", realm="DS-C40B973F", nonce="n_conn0", stale="false"'},
                    )
                return httpx.Response(200, headers={"Content-Type": "multipart/mixed; boundary=boundary"}, content=b"")

            # Connection 1: transient 401 stale="false" even after auth (e.g. webs nonce glitch)
            if conn_num == 1:
                return httpx.Response(
                    401,
                    headers={"WWW-Authenticate": 'Digest qop="auth", realm="DS-C40B973F", nonce="n_conn1", stale="false"'},
                    text="Unauthorized",
                )

            # Connection 2 (1/1 fresh retry): recovers to 200 OK -> stop test cleanly!
            if not has_auth:
                return httpx.Response(
                    401,
                    headers={"WWW-Authenticate": 'Digest qop="auth", realm="DS-C40B973F", nonce="n_conn2", stale="false"'},
                )
            stop_event.set()
            return httpx.Response(200, headers={"Content-Type": "multipart/mixed; boundary=boundary"}, content=b"")

        return httpx.MockTransport(handler)

    orig_async_client = httpx.AsyncClient

    def patched_client(*args, **kwargs):
        kwargs["transport"] = make_transport()
        return orig_async_client(*args, **kwargs)

    dev_info = {
        "id": 901,
        "name": "A.CC.HC",
        "host": "192.0.2.31",
        "port": 80,
        "username": "admin",
        "password": "canteen_secret_pw",
        "use_https": False,
    }

    with patch("app.services.alert_stream.httpx.AsyncClient", side_effect=patched_client):
        # Also speed up normal reconnect sleep from 3.0s to instant for unit test
        orig_wait_for = asyncio.wait_for

        async def fast_wait_for(aw, timeout=None):
            if timeout is not None and timeout >= 1.0:
                timeout = 0.01
            return await orig_wait_for(aw, timeout=timeout)

        with patch("app.services.alert_stream.asyncio.wait_for", side_effect=fast_wait_for):
            await orig_wait_for(mgr._stream_device(dev_info, stop_event), timeout=5.0)

    # Circuit breaker MUST NOT have tripped!
    assert tripped == []
    assert phase["conn_idx"] == 3
    # Every reconnect started with a fresh DigestAuth (NO stale preemptive Authorization header!)
    assert phase["first_req_had_auth_per_conn"] == [False, False, False]


async def test_alert_stream_trips_circuit_breaker_if_fresh_retry_still_401():
    """After prior valid auth, if the 1/1 fresh DigestAuth retry STILL returns 401
    (e.g. password was genuinely changed on the device), AlertStream MUST trip the
    401 Circuit Breaker immediately without looping.
    """
    mgr = AlertStreamManager()
    mgr._auth_retry_delay = 0.0
    tripped: list[int] = []

    async def fake_trip(device_id: int) -> None:
        tripped.append(device_id)

    mgr._trip_auth_error = fake_trip  # type: ignore[method-assign]
    stop_event = asyncio.Event()
    phase = {"conn_idx": 0}

    def make_transport():
        conn_num = phase["conn_idx"]
        phase["conn_idx"] += 1

        def handler(request: httpx.Request) -> httpx.Response:
            has_auth = "authorization" in {k.lower() for k in request.headers.keys()}
            if conn_num == 0:
                if not has_auth:
                    return httpx.Response(401, headers={"WWW-Authenticate": 'Digest qop="auth", realm="DS", nonce="n0"'})
                return httpx.Response(200, headers={"Content-Type": "multipart/mixed; boundary=boundary"}, content=b"")
            return httpx.Response(
                401,
                headers={"WWW-Authenticate": f'Digest qop="auth", realm="DS", nonce="n{conn_num}", stale="false"'},
                text="Unauthorized",
            )

        return httpx.MockTransport(handler)

    orig_async_client = httpx.AsyncClient

    def patched_client(*args, **kwargs):
        kwargs["transport"] = make_transport()
        return orig_async_client(*args, **kwargs)

    dev_info = {
        "id": 902, "name": "A.CC.QA", "host": "192.0.2.32", "port": 80,
        "username": "admin", "password": "changed_pw", "use_https": False,
    }
    orig_wait_for = asyncio.wait_for

    async def fast_wait_for(aw, timeout=None):
        if timeout is not None and timeout >= 1.0:
            timeout = 0.01
        return await orig_wait_for(aw, timeout=timeout)

    with patch("app.services.alert_stream.httpx.AsyncClient", side_effect=patched_client):
        with patch("app.services.alert_stream.asyncio.wait_for", side_effect=fast_wait_for):
            await orig_wait_for(mgr._stream_device(dev_info, stop_event), timeout=5.0)

    assert tripped == [902]
    assert mgr._status[902]["state"] == "auth_error"
    # Conn 0 (OK) + Conn 1 (401 -> 1 retry) + Conn 2 (401 -> trips breaker) = 3 total
    assert phase["conn_idx"] == 3


async def test_shared_digest_auth_stays_alive_without_churn_and_recovers_on_stale_false_401():
    """Verify DeviceConnectionManager keeps DigestAuth alive without 45s churn (avoiding GoAhead webs
    session table exhaustion) AND HikvisionAdapter recovers cleanly when a cached DigestAuth
    actually receives HTTP 401 stale="false" from DS-K1A802AMF-B.
    """
    host = f"192.0.2.{uuid.uuid4().int % 150 + 60}"
    device_connection_manager.invalidate_device(host, 80)

    try:
        # Part A: DigestAuth is reused without artificial 45s churn
        st = device_connection_manager.get_state(host, 80, False)
        auth1 = st.get_or_create_digest_auth("admin", "pw_acc")
        auth2 = st.get_or_create_digest_auth("admin", "pw_acc")
        assert auth2 is auth1

        # Part B: Cached DigestAuth gets 401 with stale="false" even if has_authenticated_ok=False -> recovers!
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            auth_hdr = request.headers.get("Authorization", "")
            if not auth_hdr:
                return httpx.Response(
                    401,
                    headers={"WWW-Authenticate": 'Digest qop="auth", realm="DS-C40B973F", nonce="fresh_n", stale="false"'},
                )
            if 'nonce="expired_n"' in auth_hdr:
                # Simulate DS-K1A802AMF-B rejecting expired nonce with stale="false" and NO fresh challenge header
                return httpx.Response(401, text="Nonce expired")
            return httpx.Response(200, text="<DeviceInfo><model>DS-K1A802AMF-B</model></DeviceInfo>")

        # Pre-seed a stale challenge on shared DigestAuth while has_authenticated_ok is False
        st.has_authenticated_ok = False
        stale_auth = st.get_or_create_digest_auth("admin", "pw_acc")
        stale_auth._last_challenge = httpx._auth._DigestAuthChallenge(
            realm=b"DS-C40B973F",
            nonce=b"expired_n",
            algorithm="MD5",
            opaque=b"",
            qop=b"auth",
        )

        ad = HikvisionAdapter(
            {"host": host, "port": 80, "username": "admin", "password": "pw_acc"},
            transport=httpx.MockTransport(handler),
            use_shared_pool=True,
        )
        ad._nonce_retry_delay = 0.0

        status, text = await ad._request("GET", "/ISAPI/System/deviceInfo")
        assert status == 200
        assert "DS-K1A802AMF-B" in text
        assert ad.auth_failed is False
        # Credentials are now marked verified in shared state
        assert device_connection_manager.is_credentials_verified(host, 80, "admin", "pw_acc") is True
    finally:
        device_connection_manager.invalidate_device(host, 80)


async def test_alert_stream_handshake_serialized_with_device_gate_and_released_for_streaming():
    """AlertStream Digest handshake MUST share device_connection_manager.acquire_device_slot with
    HikvisionAdapter so concurrent handshakes never collide on GoAhead webs, and MUST release
    the slot immediately once HTTP 200 streaming starts so normal ISAPI calls are never blocked.
    """
    host = f"192.0.2.{uuid.uuid4().int % 100 + 110}"
    device_connection_manager.invalidate_device(host, 80)

    timeline: list[str] = []
    handshake_started = asyncio.Event()
    stream_entered = asyncio.Event()
    stop_event = asyncio.Event()

    class _StreamingResp:
        status_code = 200
        headers = {"content-type": "multipart/mixed; boundary=boundary"}

        async def __aenter__(self):
            timeline.append("stream_handshake_start")
            handshake_started.set()
            return self

        async def __aexit__(self, *args):
            return False

        async def aiter_bytes(self):
            stream_entered.set()
            await stop_event.wait()
            if False:
                yield b""

    class _StreamingClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        def stream(self, method: str, url: str, auth=None):
            return _StreamingResp()

    mgr = AlertStreamManager()
    dev_info = {
        "id": 910, "name": "A.CC.HC", "host": host, "port": 80,
        "username": "admin", "password": "pw", "use_https": False,
    }

    try:
        with patch("app.services.alert_stream.httpx.AsyncClient", _StreamingClient):
            # Hold the per-device gate as if HikvisionAdapter._request is mid-handshake
            async with device_connection_manager.acquire_device_slot(host, 80):
                timeline.append("adapter_slot_acquired")
                task = asyncio.create_task(mgr._stream_device(dev_info, stop_event))
                await asyncio.sleep(0.05)
                # AlertStream handshake MUST NOT have entered while adapter holds the gate!
                assert not handshake_started.is_set()
                timeline.append("adapter_slot_releasing")

            # Once adapter releases gate, AlertStream handshake runs and enters streaming phase
            await asyncio.wait_for(stream_entered.wait(), timeout=3.0)
            assert timeline == ["adapter_slot_acquired", "adapter_slot_releasing", "stream_handshake_start"]

            # While AlertStream is actively streaming (waiting in aiter_bytes), the gate MUST be free!
            assert device_connection_manager.is_device_slot_busy(host, 80) is False
            async with device_connection_manager.acquire_device_slot(host, 80):
                pass  # Acquires immediately without deadlock!

            stop_event.set()
            await asyncio.wait_for(task, timeout=3.0)
    finally:
        device_connection_manager.invalidate_device(host, 80)


async def test_parse_401_usercheck_xml_and_never_retry_when_locked_or_wrong_password():
    """Verify Hikvision 401 XML/JSON diagnostics (lockStatus, unlockTime, retryLoginTime)
    are parsed clearly AND suppress retries even on previously-authenticated adapters so we
    never burn hardware lockout attempts.
    """
    locked_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<userCheck version="2.0"><statusValue>401</statusValue>'
        '<statusString>Unauthorized</statusString><lockStatus>lock</lockStatus>'
        '<unlockTime>1740</unlockTime></userCheck>'
    )
    d_lock = parse_hikvision_auth_error_detail(locked_xml)
    assert d_lock["is_locked"] is True
    assert d_lock["unlock_time"] == 1740
    msg_lock = format_hikvision_auth_error(locked_xml, verified_before=True, cooldown_seconds=1755)
    assert "KHÓA tạm thời" in msg_lock and "1740s" in msg_lock

    wrong_pw_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<userCheck version="2.0"><statusValue>401</statusValue>'
        '<retryLoginTime>4</retryLoginTime></userCheck>'
    )
    d_wrong = parse_hikvision_auth_error_detail(wrong_pw_xml)
    assert d_wrong["retry_login_time"] == 4
    msg_wrong = format_hikvision_auth_error(wrong_pw_xml)
    assert "còn 4 lần thử" in msg_wrong

    # Even if adapter was previously authenticated OK, hardware lockStatus=lock MUST stop with 0 retries!
    calls = {"n": 0}

    def locked_handler(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(
            401,
            headers={"WWW-Authenticate": 'Digest qop="auth", realm="DS", nonce="n_lock", stale="false"'},
            text=locked_xml,
        )

    ad = HikvisionAdapter(
        {"host": "192.0.2.199", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(locked_handler),
    )
    ad._has_authenticated_ok = True
    ad._nonce_retry_delay = 0.0
    st, _ = await ad._request("GET", "/ISAPI/System/deviceInfo")
    assert st == 401
    assert ad.auth_failed is True
    assert ad.last_401_detail.get("is_locked") is True
    # 1 unauth challenge + 1 auth attempt = 2 raw requests; ZERO extra retries!
    assert calls["n"] == 2


async def test_verified_credentials_safe_cooldown_self_healing_vs_unverified_hard_breaker(db, monkeypatch):
    """Verified credentials (previously HTTP 200 OK) enter a 6m->10m->15m safe cooldown on 401
    and self-heal with 1 single read-only probe once cooldown elapses; unverified wrong passwords
    stay permanently paused by the hard 401 Circuit Breaker.
    """
    uid = _uid()
    host_v = f"10.60.1.{uuid.uuid4().int % 180 + 20}"
    host_u = f"10.60.2.{uuid.uuid4().int % 180 + 20}"
    device_connection_manager.invalidate_device(host_v, 80)
    device_connection_manager.invalidate_device(host_u, 80)

    dev_verified = Device(
        name=f"A.CC.VER-{uid}",
        host=host_v,
        port=80,
        username="admin",
        password=encrypt_secret("good_pw"),
        use_https=False,
        model="DS-K1A802AMF-B",
        door_count=0,
        is_active=True,
        is_online=True,
        status="online",
    )
    dev_unverified = Device(
        name=f"A.CC.BAD-{uid}",
        host=host_u,
        port=80,
        username="admin",
        password=encrypt_secret("wrong_pw"),
        use_https=False,
        model="DS-K1A802AMF-B",
        door_count=0,
        is_active=True,
        is_online=False,
        status="offline",
    )
    db.add_all([dev_verified, dev_unverified])
    await db.flush()

    try:
        # 1) Mark dev_verified as previously authenticated HTTP 200 OK; leave dev_unverified unverified
        device_connection_manager.mark_authenticated(host_v, 80, False, username="admin", password="good_pw")
        assert device_connection_manager.is_credentials_verified(host_v, 80, "admin", "good_pw") is True
        assert device_connection_manager.is_credentials_verified(host_u, 80, "admin", "wrong_pw") is False

        # 2) Both trip 401 -> dev_verified gets 6m safe cooldown; dev_unverified gets hard permanent breaker
        device_service.mark_device_auth_error(dev_verified)
        device_service.mark_device_auth_error(dev_unverified)
        assert dev_verified.status == "auth_error"
        assert "tự thử lại 1 lần" in (dev_verified.last_error or "")
        assert dev_unverified.status == "auth_error"

        # 3) Immediately during cooldown, check_all_devices skips BOTH with 0 probes!
        probed: list[str] = []

        class _HealAdapter:
            auth_failed = False
            last_401_body = ""

            def __init__(self, d):
                self.d = d

            async def get_health(self, *, allow_auth_retry: bool = True):
                probed.append(self.d.host)
                return {"online": True, "status_code": 200, "auth_error": False, "message": "OK", "model": "DS-K1A802AMF-B"}

        monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _HealAdapter(d))

        res_during = await device_service.check_all_devices(db, update=True, skip_busy_applying=True)
        assert host_v not in probed
        assert host_u not in probed
        assert any(r["id"] == dev_verified.id and r["skipped"] is True for r in res_during)
        assert any(r["id"] == dev_unverified.id and r["skipped"] is True for r in res_during)

        # 4) Advance dev_verified's cooldown past expiry -> ONLY dev_verified runs 1 single recovery probe and heals to Online!
        st_v = device_connection_manager.get_state(host_v, 80, False)
        assert st_v.auth_cooldown_until_mono is not None
        assert st_v.auth_cooldown_attempts == 1
        st_v.auth_cooldown_until_mono = time.monotonic() - 1.0

        res_after = await device_service.check_all_devices(db, update=True, skip_busy_applying=True)
        assert host_v in probed
        assert host_u not in probed  # Unverified wrong password STILL permanently skipped!
        assert dev_verified.status == "online"
        assert dev_verified.is_online is True
        assert dev_verified.last_error is None
        assert dev_unverified.status == "auth_error"
        assert any(r["id"] == dev_verified.id and r["online"] is True for r in res_after)
        assert VERIFIED_AUTH_COOLDOWN_SCHEDULE[0] >= 300.0
    finally:
        device_connection_manager.invalidate_device(host_v, 80)
        device_connection_manager.invalidate_device(host_u, 80)


# ============================================================================
# 3. Backup Restore Cache Reset & Cross-Server Encryption Key Audit
# ============================================================================


async def test_restore_backup_resets_connection_cache_and_reports_undecryptable_passwords(tmp_path: Path):
    """Restoring a backup encrypted with a different server key clears pooled states and
    surfaces undecryptable device names instead of failing silently with 401.
    """
    src_db = tmp_path / "src.db"
    target_db = tmp_path / "live.db"
    backups_dir = tmp_path / "backups"
    faces_dir = tmp_path / "faces"

    # Build a minimal valid SQLite DB with 1 readable password and 1 undecryptable enc: token
    con = sqlite3.connect(str(src_db))
    con.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT);
        CREATE TABLE persons (id INTEGER PRIMARY KEY, employee_no TEXT);
        CREATE TABLE access_groups (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE devices (id INTEGER PRIMARY KEY, name TEXT, host TEXT, port INTEGER, username TEXT, password TEXT);
    """)
    con.execute(
        "INSERT INTO devices (name, host, port, username, password) VALUES (?, ?, ?, ?, ?)",
        ("A.COR.1", "192.0.2.10", 80, "admin", encrypt_secret("valid_pw")),
    )
    con.execute(
        "INSERT INTO devices (name, host, port, username, password) VALUES (?, ?, ?, ?, ?)",
        ("A.CC.HC", "192.0.2.31", 80, "admin", "enc:gAAAAAB_invalid_foreign_server_fernet_token_1234567890"),
    )
    con.commit()
    con.close()

    zip_path = tmp_path / "cross_server.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(src_db, arcname="hikaccess.db")

    # Populate a cached state before restore
    device_connection_manager.get_state("192.0.2.31", 80, False).has_authenticated_ok = True

    async def noop_dispose():
        return None

    with patch.object(backup_service, "_migrate_restored_sqlite_sync", lambda _p: None):
        res = await backup_service.restore_backup(
            zip_path,
            db_path=target_db,
            backups_dir=backups_dir,
            faces_dir=faces_dir,
            dispose_engine_fn=noop_dispose,
        )

    assert res["ok"] is True
    assert res["undecryptable_device_passwords"] == ["A.CC.HC"]
    # Connection manager state was cleared on restore
    assert device_connection_manager.get_state("192.0.2.31", 80, False).has_authenticated_ok is False

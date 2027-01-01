import asyncio
import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models import AccessEvent, Base, ThirdPartyDbConfig, User
from app.services import sql_server_service as service


def event(i, employee="0123", kind="ACCESS_GRANTED"):
    return AccessEvent(event_id=str(i), event_type=kind, employee_no=employee,
                       timestamp=datetime(2025, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=i))


@pytest_asyncio.fixture
async def factory(tmp_path, monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///" + str(tmp_path / "test.db"))
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as db:
        db.add(ThirdPartyDbConfig(enabled=False, host="example.invalid", database="test",
                                  username="mock", only_valid_auth=True,
                                  column_mapping=json.dumps(service.DEFAULT_MAPPING)))
        await db.commit()

    async def session():
        async with factory() as db:
            yield db

    monkeypatch.setitem(app.dependency_overrides, get_db, session)
    monkeypatch.setattr(service, "async_session_factory", factory)
    monkeypatch.setattr(service, "_drain_task", None)
    monkeypatch.setattr(service, "_drain_status", None)
    monkeypatch.setattr(service, "_sync_lock", asyncio.Lock())
    monkeypatch.setattr(service, "_queue_gate", asyncio.Lock())
    monkeypatch.setattr(service, "detect_available_drivers", lambda: {})
    monkeypatch.setattr(service, "_open_mssql_connection", lambda *a, **k: pytest.fail("real SQL"))
    yield factory
    await service.finish_drain()
    await engine.dispose()


@pytest.mark.asyncio
async def test_snapshot_multi_batch_overlap_and_replay(factory, monkeypatch):
    batches = []
    entered, resume = asyncio.Event(), asyncio.Event()
    original = service.sync_pending_events

    async def paused(db, **kwargs):
        if kwargs.get("event_ids") and not entered.is_set():
            entered.set()
            await resume.wait()
        return await original(db, **kwargs)

    def success(*args):
        ids = [i for i, _ in args[-1]]
        batches.append(ids)
        return dict(succeeded_ids=ids, failed={})

    monkeypatch.setattr(service, "sync_pending_events", paused)
    monkeypatch.setattr(service, "_push_batch_sync", success)
    async with factory() as db:
        db.add_all([event(i) for i in range(1001)] + [event(1001, None), event(1002, kind="ACCESS_DENIED")])
        await db.commit()
        first = await service.start_drain(db, "test")
        try:
            await asyncio.wait_for(entered.wait(), 3)
            assert first["total"] == 1002
            db.add(User(username="observer", role="ADMIN", is_active=True,
                        password_hash=hash_password("Fixture123!")))
            await db.commit()
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="http://test") as reopened:
                reopened.cookies.set("access_token", create_access_token({"sub": "observer"}))
                reopened.cookies.set("csrf_token", "fixture")
                reopened.headers["X-CSRF-Token"] = "fixture"
                status = await reopened.get("/api/v1/sql-server/status")
                assert status.json()["drain"] == first
                assert (await reopened.post("/api/v1/sql-server/sync-all")).json() == first
                assert (await reopened.post("/api/v1/sql-server/sync-now", json={})).status_code == 409
            assert (await service.start_drain(db, "test"))["id"] == first["id"]
            for force in (False, True):
                assert (await service.sync_and_commit(db, force=force))["status"] == "busy"
            db.add(event(-1))
            await db.commit()
        finally:
            resume.set()
    await service.finish_drain()
    state = service.drain_status()
    assert state["state"] == "completed" and state["processed"] == 1002
    assert state["remaining"] == 0 and state["skipped_no_id"] == 1
    assert list(map(len, batches)) == [500, 500, 1]
    assert len(set(sum(batches, []))) == 1001
    async with factory() as db:
        assert not (await db.scalar(select(ThirdPartyDbConfig))).enabled
        waiting = await db.scalars(select(AccessEvent.event_id).where(~AccessEvent.sql_synced))
        assert set(waiting) == {"1002", "-1"}
        assert (await service.start_drain(db, "test"))["total"] == 1
        await service.finish_drain()
        assert (await service.start_drain(db, "test"))["total"] == 0
        assert service.drain_status()["state"] == "completed"
    assert sum(map(len, batches)) == 1002


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["partial", "stalled", "exception"])
async def test_stop_after_first_error_or_no_progress(factory, monkeypatch, failure):
    calls = []

    def fail(*args):
        calls.append(1)
        ids = [i for i, _ in args[-1]]
        if failure == "exception":
            raise RuntimeError("private driver text")
        if failure == "partial":
            return dict(succeeded_ids=ids[1:], failed={ids[0]: "private driver text"})
        return dict(succeeded_ids=[], failed={})

    monkeypatch.setattr(service, "_push_batch_sync", fail)
    async with factory() as db:
        db.add_all([event(i) for i in range(501)])
        await db.commit()
        await service.start_drain(db, "test")
    await asyncio.wait_for(service.finish_drain(), 5)
    run = service.drain_status()
    assert len(calls) == 1 and run["state"] == "stopped"
    assert run["remaining"] == (2 if failure == "partial" else 501)
    assert run["failed"] == (1 if failure == "partial" else 0)
    assert run["message"] and "private driver text" not in str(run)


@pytest.mark.asyncio
async def test_api_permissions_and_status_after_reopen(factory):
    async with factory() as db:
        for role in ("ADMIN", "HR"):
            db.add(User(username=role, role=role, is_active=True, password_hash=hash_password("Fixture123!")))
        await db.commit()
    url = "/api/v1/sql-server/sync-all"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        client.cookies.set("csrf_token", "fixture")
        client.cookies.set("access_token", create_access_token({"sub":"ADMIN"}))
        assert (await client.post(url)).status_code == 403
        client.headers["X-CSRF-Token"] = "fixture"
        started = await client.post(url)
        assert started.status_code == 200 and started.json()["total"] == 0
        assert 'id="btnSyncAll"' in (await client.get("/sql-server")).text
        client.cookies.set("access_token", create_access_token({"sub":"HR"}))
        assert (await client.post(url)).status_code == 403
        assert 'id="btnSyncAll"' not in (await client.get("/sql-server")).text
        assert (await client.get("/api/v1/sql-server/status")).json()["drain"] == started.json()


def test_progress_ui_and_automatic_refresh():
    if not shutil.which("node"):
        pytest.skip("Node required")
    html = (Path(__file__).parents[1] / "app/templates/sql_server/index.html").read_text(encoding="utf8")
    code = html[html.index("function renderDrivers"):html.index("async function saveConfig")]
    subprocess.run(["node", "-e", """
const assert=require('node:assert/strict'), nodes={};
const el=id=>nodes[id]??={style:{},classList:{add(){},remove(){}},setAttribute(k,v){this[k]=v}};
const document={getElementById:el,querySelectorAll:()=>[]};
let delay, next, run={state:'running',total:1200,processed:500,remaining:700,failed:0,skipped_no_id:0};
function setTimeout(fn,ms){next=fn; delay=ms}
function clearTimeout(){}
async function api(){return {stats:{pending_count:740},drain:run}}
""" + code + """
(async()=>{
 el('cfgHost').value='unsaved';
 await refreshStatus();
 assert.equal(el('drainBar')['aria-valuenow'],'41');
 assert.equal(el('btnSyncAll').disabled,true);
 assert.equal(el('statPending').textContent,740);
 assert.equal(delay,2000);
 run={...run,state:'stopped',message:'pause'};
 await next();
 assert.match(el('drainDetails').textContent,/pause/);
 assert.equal(el('btnSyncNow').disabled,false);
 assert.equal(delay,10000);
 run={...run,state:'completed',remaining:0,processed:1200,message:''};
 await next();
 assert.equal(el('drainBar').style.width,'100%');
 assert.equal(el('cfgHost').value,'unsaved');
})().catch(e=>{console.error(e);process.exitCode=1});
"""], check=True)

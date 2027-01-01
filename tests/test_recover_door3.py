import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.models import Base, AuditLog
from tools import recover_door3 as r


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with AsyncSession(engine, expire_on_commit=False) as session:
        yield session
    await engine.dispose()


def row(serial=1, emp="01", door=3, minor=38, hour=8):
    return dict(major=5, minor=minor, doorNo=door, serialNo=serial,
                employeeNoString=emp, time=(r.START + timedelta(hours=hour)).isoformat())


class FakeSQL:
    def __init__(self):
        self.cfg = SimpleNamespace(format_options="{}", direction_default="")
        self.store = {}
        self.pushed = []

    def read(self):
        return self.store.copy()

    def push(self, payload):
        for event_id, values in payload:
            self.pushed.append(event_id)
            stamp = r.datetime.fromisoformat(values["event_datetime"]).replace(tzinfo=r.VN)
            key = r.norm(values["employee_no"]), stamp
            assert key not in self.store
            self.store[key] = [(r.NAME, "test", 0)]


async def seed(db, monkeypatch):
    monkeypatch.setattr(r.settings, "timezone", "Asia/Ho_Chi_Minh")
    d = r.Device(name=r.NAME, host="example.invalid", serial="test", model=r.MODEL, door_count=4,
                 door_labels=json.dumps({"3": {"code": r.DOOR}}))
    p = r.Person(employee_no="00000001", full_name="Synthetic",
                 validity_start=r.utc(r.START), validity_end=r.utc(r.END))
    db.add_all([d, p])
    await db.flush()
    return d, p


@pytest.mark.asyncio
async def test_plan_apply_replay(db, monkeypatch):
    d, p = await seed(db, monkeypatch)
    sql = FakeSQL()
    rows = [row(), row(2), row(3, door=2, hour=10), row(4, minor=39), row(5, minor=21),
            row(6, emp="999"), row(7, hour=-1), row(8, hour=744)]
    pending, counts, token = await r.plan(db, d, rows, sql)
    assert counts == dict(door3_raw=3, duplicate=1, review_identity=1, candidate=1)
    assert not sql.pushed
    await r.apply(db, d, pending, sql, token)
    assert len(sql.pushed) == 1
    assert not (await r.plan(db, d, rows, sql))[0]
    ev = await db.get(r.AccessEvent, sql.pushed[0])
    assert ev.sql_synced and ev.employee_no == p.employee_no and ev.door_no == 3
    assert (await db.scalars(select(AuditLog).where(AuditLog.action == "DOOR3_VERIFIED"))).first()


@pytest.mark.asyncio
async def test_other_sources_and_ambiguous_identity(db, monkeypatch):
    d, p = await seed(db, monkeypatch)
    sql = FakeSQL()
    sql.store["1", r.START + timedelta(hours=9)] = [("other", "test", 0)]
    await r.events.ingest_raw_event_record(db, None, row(33, door=2, hour=10))
    rows = [row(), row(2, door=2), row(3, hour=9), row(4, hour=10)]
    pending, counts, _ = await r.plan(db, d, rows, sql)
    assert not pending and counts["review_identity"] == counts["review_web"] == counts["existing_sql"] == 1
    for attr, bad in [("status", "inactive"), ("validity_start", None),
                      ("validity_end", r.utc(r.START)), ("validity_start", r.utc(r.END))]:
        old = getattr(p, attr)
        setattr(p, attr, bad)
        assert not (await r.plan(db, d, [row()], sql))[0]
        setattr(p, attr, old)
    db.add(r.Person(employee_no="1", full_name="Test"))
    assert not (await r.plan(db, d, [row()], sql))[0]
    with pytest.raises(r.Stop):
        await r.plan(db, d, [row(), row(hour=11)], sql)


@pytest.mark.asyncio
async def test_cli_preview_and_interrupted_push(tmp_path, monkeypatch):
    awaitable = tmp_path / "test.db"
    url = "sqlite+aiosqlite:///" + str(awaitable)
    monkeypatch.setattr(r.settings, "database_url", url)
    monkeypatch.setattr(r.socket, "gethostname", lambda: "test")
    monkeypatch.setattr(r.socket.socket, "connect_ex", lambda *_: 1)
    monkeypatch.setattr(r.subprocess, "check_output",
                        lambda cmd, **kw: r.FIX if "rev-parse" in cmd else b"")
    engine = create_async_engine(url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    target = FakeSQL()
    rows = [row(), row(2, hour=9)]
    async with AsyncSession(engine, expire_on_commit=False) as db:
        d, _ = await seed(db, monkeypatch)
        db.add(r.sql.ThirdPartyDbConfig())
        await db.commit()
        token = (await r.plan(db, d, rows, target))[2]
    monkeypatch.setattr(r, "fetch", lambda _: rows)
    monkeypatch.setattr(r, "Target", lambda *_: target)
    args = SimpleNamespace(apply=None, server="test", database=str(awaitable), controller=d.host,
                           sql_host="test", sql_database="TestData", sql_table="TestEvents", maintenance=True, history_verified=True, backup_verified=True)
    await r.run(args)
    assert not target.pushed
    args.apply = "bad"
    with pytest.raises(r.Stop, match="Preview changed"):
        await r.run(args)
    args.apply = token
    push = target.push

    def interrupt(payload):
        push(payload[:1])
        raise r.Stop("simulated interruption")

    target.push = interrupt
    with pytest.raises(r.Stop, match="interruption"):
        await r.run(args)
    async with AsyncSession(engine) as db:
        assert not (await db.scalars(select(r.AccessEvent))).all()
        assert (await db.scalars(select(AuditLog))).one().action == "DOOR3_INTENT"
        pending, counts, new = await r.plan(db, d, rows, target)
        assert len(pending) == 1 and counts["existing_sql"] == 1 and new != token
    target.push = push
    args.apply = new
    await r.run(args)
    await r.run(args)
    assert len(target.pushed) == len(target.store) == 2
    await engine.dispose()


@pytest.mark.asyncio
async def test_real_push_service_with_memory_driver(db, monkeypatch):
    d, _ = await seed(db, monkeypatch)
    mapping = dict(employee_no="ID", event_datetime="datetime", device_name="device",
                   device_serial="deviceno")
    cfg = r.sql.ThirdPartyDbConfig(host="example.invalid", port=1433, database="TestData",
        schema_name="dbo", table_name="TestEvents", only_valid_auth=True, enabled=True,
        username="", password_encrypted="", column_mapping=json.dumps(mapping),
        format_options="{}", driver_preference="auto")
    storage = []

    class Cursor:
        def cursor(self):
            return self

        def execute(self, statement, params):
            if statement.startswith("SELECT"):
                return
            assert "IF NOT EXISTS" in statement and "[dbo].[TestEvents]" in statement
            assert params[0] == "00000001"
            self.staged = (params[0], r.datetime.fromisoformat(params[1]), d.name, d.serial)

        def fetchall(self):
            return list(storage)

        def commit(self):
            storage.append(self.staged)

        def close(self):
            pass

    monkeypatch.setattr(r.sql, "_open_mssql_connection", lambda *_a, **_k: (Cursor(), "mock", "%s"))
    monkeypatch.setattr(r.sql, "_inspect_table_columns_sync", lambda *_: {})
    target = r.Target(cfg, cfg.host, cfg.database, cfg.table_name)
    pending, _, token = await r.plan(db, d, [row(), row(3, door=2, hour=9)], target)
    await r.apply(db, d, pending, target, token)
    assert len(storage) == 1
    assert not (await r.plan(db, d, [row()], target))[0]


@pytest.mark.asyncio
async def test_change_after_preview_blocks_push(db, monkeypatch):
    d, _ = await seed(db, monkeypatch)
    target = FakeSQL()
    pending, _, token = await r.plan(db, d, [row()], target)
    target.store[pending[0][0]] = [("other", "test", 0)]
    with pytest.raises(r.Stop, match="SQL changed"):
        await r.apply(db, d, pending, target, token)
    assert not target.pushed
    await db.rollback()


def test_month_pages_and_boundaries(monkeypatch):
    monkeypatch.setattr(r.time, "sleep", lambda _: None)
    calls = []

    def request(path, body):
        q = body["AcsEventCond"]
        start = r.datetime.fromisoformat(q["startTime"])
        assert start.hour == 0 and start.month == 12 and start.year == 2026
        assert start.utcoffset() == timedelta(hours=7)
        assert r.datetime.fromisoformat(q["endTime"]) == start + timedelta(days=1, seconds=-1)
        calls.append((start.day, q["searchID"], q["searchResultPosition"]))
        items = []
        if start.day in (1, 31):
            index = q["searchResultPosition"]
            items = [dict(row(start.day * 10 + index), time=q["startTime"] if index == 0 else q["endTime"])]
        data = dict(totalMatches=2 if items else 0, numOfMatches=len(items), InfoList=items)
        return json.dumps({"AcsEvent": data}).replace("}]", ",}]")

    rows = r.read_month(request)
    assert len(rows) == 4 and len(calls) == 33
    assert len({sid for _, sid, _ in calls}) == 31
    assert rows[0]["time"] == "2026-12-01T00:00:00+07:00"
    assert rows[-1]["time"] == "2026-12-31T23:59:59+07:00"
    assert r.coverage(rows)["empty_days_controller"] == list(range(2, 31))


@pytest.mark.parametrize("bad", ["empty", "duplicate", "outside"])
def test_incomplete_month_stops(monkeypatch, bad):
    monkeypatch.setattr(r.time, "sleep", lambda _: None)
    items = {"empty": [], "duplicate": [row(), row()], "outside": [row(hour=24)]}[bad]
    with pytest.raises(r.Stop):
        r.read_month(lambda *_: json.dumps({"AcsEvent": dict(
            totalMatches=2, numOfMatches=len(items), InfoList=items)}))

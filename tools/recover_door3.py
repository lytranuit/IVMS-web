"""Standalone, bounded incident recovery. No application lifespan or queue worker."""
import argparse
import asyncio
import hashlib
import json
import logging
import socket
import subprocess
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.etree import ElementTree

import httpx
from sqlalchemy import or_, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.adapters.event_json import load_event_json
from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.config import settings
from app.core.datetime_utils import ensure_aware_utc as utc
from app.models.access_event import AccessEvent
from app.models.device import Device
from app.models.person import Person
from app.services import audit_service, event_service as events, sql_server_service as sql

VN = timezone(timedelta(hours=7))
START = datetime(2026, 12, 1, tzinfo=VN)
END = datetime(2027, 1, 1, tzinfo=VN)
NAME = "A.MF2.F1.8"
DOOR = "R.MF2.F1.27"
MODEL = "DS-K2604T"
FIX = "b979165e76bcb4da6e10eec3a3fb353fba3508dc"


class Stop(Exception):
    pass


def check(ok, reason):
    if not ok:
        raise Stop(reason)


def norm(value):
    raw = str(value or "").strip()
    return raw.lstrip("0") if raw.isascii() and raw.isdigit() else ""


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def fetch(device):
    adapter = HikvisionAdapter(device, use_shared_pool=False)
    check(adapter._device_password and device.username, "Missing configured credential")
    with httpx.Client(base_url=adapter.base, timeout=15, trust_env=False) as client:
        def request(path, body=None):
            response = client.request("POST" if body else "GET", "/ISAPI/" + path,
                                      auth=adapter._get_digest_auth(fresh=True),
                                      **({"json": body} if body else {}))
            check(response.status_code == 200, f"Device HTTP {response.status_code}. Stop and inspect.")
            return response.text

        def field(path, tag):
            return ElementTree.fromstring(request(path)).findtext(".//{*}" + tag)

        check(field("System/deviceInfo", "serialNumber") == device.serial, "Serial mismatch")
        check(field("AccessControl/Door/param/3", "doorName") == DOOR, "Door mismatch")
        return read_month(request)


def read_month(request):
    rows = []
    serials = set()
    for day in range((END - START).days):
        start = START + timedelta(days=day)
        stop = start + timedelta(days=1)
        sid = uuid.uuid4().hex
        position = 0
        total = None
        for _ in range(1000):
            cond = dict(searchID=sid, searchResultPosition=position, maxResults=30,
                        major=5, minor=38, startTime=start.isoformat(),
                        endTime=(stop - timedelta(seconds=1)).isoformat())
            result = load_event_json(request("AccessControl/AcsEvent?format=json",
                                             {"AcsEventCond": cond}))["AcsEvent"]
            if total is None:
                total = int(result["totalMatches"])
            page = result.get("InfoList", [])
            check(isinstance(page, list) and len(page) == int(result["numOfMatches"])
                  and total == int(result["totalMatches"]), "Unstable result")
            for row in page:
                stamp = datetime.fromisoformat(row["time"])
                serial = int(row["serialNo"])
                check(stamp.utcoffset() == timedelta(hours=7) and start <= stamp < stop
                      and (row.get("major"), row.get("minor")) == (5, 38)
                      and serial > 0 and serial not in serials,
                      "Out-of-window or repeated event")
                serials.add(serial)
            rows.extend(page)
            position += len(page)
            time.sleep(0.15)
            if position == total:
                break
            check(page and position < total, "Incomplete page")
        else:
            raise Stop("Page limit")
    check(rows, "No source history. Verify retention.")
    return rows


def coverage(rows):
    daily = Counter(datetime.fromisoformat(row["time"]).day for row in rows)
    return {"first": min(row["time"] for row in rows),
            "last": max(row["time"] for row in rows),
            "empty_days_controller": [d for d in range(1, 32) if not daily[d]],
            "controller_rows": len(rows)}


class Target:
    def __init__(self, cfg, host, database, table):
        check(cfg.enabled and cfg.only_valid_auth and cfg.host == host and cfg.port == 1433
              and (cfg.database, cfg.schema_name, cfg.table_name) == (database, "dbo", table),
              "SQL target mismatch")
        self.table = sql.validate_identifier(table)
        self.cfg = cfg
        self.mapping = sql.parse_config_mapping(cfg)
        for field, column in (("employee_no", "ID"), ("event_datetime", "datetime"),
                              ("device_name", "device"), ("device_serial", "deviceno")):
            check(self.mapping[field] == column, "Mapping mismatch")
        self.conn_args = (host, cfg.port, cfg.database, cfg.username,
                          sql.decrypt_password(cfg.password_encrypted))
        self.driver = (cfg.driver_preference or "auto", bool(cfg.encrypt_connection))

    def read(self):
        conn, _, ph = sql._open_mssql_connection(*self.conn_args, *self.driver)
        try:
            cursor = conn.cursor()
            cursor.execute(f"SELECT [ID],[datetime],[device],[deviceno] FROM [dbo].[{self.table}] "
                           f"WHERE [datetime]>={ph} AND [datetime]<{ph}",
                           (START.replace(tzinfo=None), END.replace(tzinfo=None)))
            found = defaultdict(list)
            for emp, stamp, name, serial in cursor.fetchall():
                check(isinstance(stamp, datetime), "Unexpected SQL timestamp")
                found[norm(emp), stamp.replace(tzinfo=VN, microsecond=0)].append(
                    (str(name).strip(), str(serial).strip(), stamp.microsecond))
            return found
        finally:
            conn.close()

    def push(self, payload):
        result = sql._push_batch_sync(*self.conn_args, "dbo", self.table, self.mapping,
                                      *self.driver, payload)
        check(result["ok"] and set(result["succeeded_ids"]) == {i for i, _ in payload},
              "Partial SQL result. Keep workers stopped and preview again.")


def candidates(rows, people, counts):
    persons = defaultdict(list)
    for person in people:
        persons[norm(person.employee_no)].append(person)
    grouped = defaultdict(list)
    serials = {}
    for row in rows:
        if (row.get("major"), row.get("minor")) != (5, 38):
            continue
        stamp = datetime.fromisoformat(row["time"])
        check(stamp.utcoffset() == timedelta(hours=7) and not stamp.microsecond, "Timestamp mismatch")
        if not START <= stamp < END:
            continue
        raw = row.get("employeeNoString") or row.get("employeeNo")
        if row.get("employeeNo") and norm(row["employeeNo"]) != norm(raw):
            raise Stop("Conflicting source employee fields")
        key = norm(raw), stamp
        serial = int(row.get("serialNo") or 0)
        identity = key, row.get("doorNo")
        if serial > 0:
            check(serials.setdefault(serial, identity) == identity, "Conflicting serial")
        grouped[key].append(row)

    for key, group in sorted(grouped.items()):
        selected = [r for r in group if r.get("doorNo") == 3]
        if not selected:
            continue
        counts["door3_raw"] += len(selected)
        counts["duplicate"] += len(selected) - 1
        emp, stamp = key
        if (not emp or len(persons[emp]) != 1 or len(selected) != len(group)
                or any(int(r.get("serialNo") or 0) <= 0 for r in selected)):
            counts["review_identity"] += 1
            continue
        person = persons[emp][0]
        if (person.status != "active" or not person.validity_start or not person.validity_end
                or not utc(person.validity_start) <= stamp <= utc(person.validity_end)):
            counts["review_validity"] += 1
            continue
        yield key, person, min(selected, key=lambda r: int(r["serialNo"]))


async def plan(db, device, rows, target):
    counts = Counter()
    people = (await db.scalars(select(Person))).all()
    source = list(candidates(rows, people, counts))
    web = defaultdict(list)
    by_serial = {}
    for offset in range(0, len(source), 300):
        ids = [f"dev{device.id}:{r['serialNo']}" for _, _, r in source[offset:offset+300]]
        for ev in await db.scalars(select(AccessEvent).where(AccessEvent.event_id.in_(ids))):
            by_serial[ev.event_id] = ev
    for ev in await db.execute(select(AccessEvent.employee_no, AccessEvent.event_time,
                                     AccessEvent.timestamp).where(or_(
            AccessEvent.timestamp.between(utc(START), utc(END)),
            AccessEvent.event_time.between(utc(START), utc(END))))):
        stamp = utc(ev.event_time or ev.timestamp).astimezone(VN).replace(microsecond=0)
        web[norm(ev.employee_no), stamp].append(ev)
    existing = target.read()
    pending = []
    for key, person, row in source:
        event_id = f"dev{device.id}:{row['serialNo']}"
        ev = by_serial.get(event_id)
        hits = existing.get(key, [])
        if ev is not None or web[key]:
            counts["existing_web" if hits else "review_web"] += 1
        elif hits:
            counts["existing_sql"] += 1
        else:
            pending.append((key, person, row))
    counts["candidate"] = len(pending)
    token = digest([device.id, device.serial, device.host, device.door_labels, counts, [
        (key, p.id, p.employee_no, utc(p.validity_start), utc(p.validity_end), r["serialNo"])
        for key, p, r in pending]])
    return pending, counts, token


async def apply(db, device, pending, target, token):
    # One SQLite transaction. No pending rows are visible to the general SQL worker.
    batch = []
    payload = []
    for key, person, row in pending:
        raw = str(row.get("employeeNoString") or row.get("employeeNo")).strip()
        ref = events.PersonRef(person.employee_no, person.full_name)
        event = await events.ingest_raw_event_record(db, device, row, person_index=({raw: ref}, {}))
        check(event and event.door_no == 3 and event.event_type == "ACCESS_GRANTED"
              and event.employee_no == person.employee_no and event.device_id == device.id
              and utc(event.timestamp) == key[1], "Unexpected ingestion result")
        values = sql.extract_event_values(event, {device.id: device},
                    person_by_emp={person.employee_no: person},
                    format_options=sql.parse_config_formats(target.cfg),
                    default_direction=target.cfg.direction_default or "")
        check(values["employee_no"] == person.employee_no
              and datetime.fromisoformat(values["event_datetime"]) == key[1].replace(tzinfo=None),
              "Unexpected SQL conversion")
        batch.append((key, event))
        payload.append((event.id, values))
    before = target.read()
    check(all(key not in before for key, _ in batch), "SQL changed since preview")
    target.push(payload)
    after = target.read()
    for key, event in batch:
        check(after.get(key) == [(NAME, device.serial, 0)], "SQL readback mismatch")
        event.sql_synced = True
        event.sql_synced_at = datetime.now(timezone.utc)
    await audit_service.log(db, "door3-recovery", "DOOR3_VERIFIED", "device", str(device.id),
                            f"plan={token} count={len(batch)} ids=" + ",".join(str(e.id) for _, e in batch))
    await db.commit()


async def run(args):
    check(Path("app/main.py").is_file(), "Run in application root")
    url = make_url(settings.database_url)
    check(url.drivername == "sqlite+aiosqlite" and url.database
          and Path(url.database).resolve() == Path(args.database).resolve()
          and Path(args.database).is_file(), "Database path mismatch")
    check(args.server.lower() == socket.gethostname().lower(), "Wrong host")
    if args.apply:
        check(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == FIX,
              "Unexpected application revision")
        check(not subprocess.check_output(["git", "status", "--porcelain", "--", "app"]).strip(),
              "Application code differs from reviewed version")
        check(args.maintenance and args.history_verified and args.backup_verified,
              "Apply requires maintenance, backup and HR review")
        with socket.socket() as probe:
            check(probe.connect_ex(("127.0.0.1", 8000)) != 0, "Local worker may be active")
    mode = "rw" if args.apply else "ro"
    engine = create_async_engine(f"sqlite+aiosqlite:///{Path(args.database).resolve().as_uri()}?mode={mode}&uri=true")
    try:
        async with AsyncSession(engine, expire_on_commit=False) as db:
            device = (await db.scalars(select(Device).where(Device.name == NAME))).one()
            check(device.model == MODEL and device.host == args.controller and device.port == 80
                  and device.serial and device.is_active and device.door_count == 4
                  and json.loads(device.door_labels)["3"]["code"] == DOOR, "Controller mismatch")
            cfg = (await db.scalars(select(sql.ThirdPartyDbConfig))).one()
            target = Target(cfg, args.sql_host, args.sql_database, args.sql_table)
            rows = fetch(device)
            print(json.dumps(coverage(rows)), flush=True)
            pending, counts, token = await plan(db, device, rows, target)
            print(json.dumps(dict(counts=counts, plan=token), sort_keys=True), flush=True)
            if not args.apply or not pending:
                return
            check(args.apply == token, "Preview changed")
            await audit_service.log(db, "door3-recovery", "DOOR3_INTENT", "device", str(device.id),
                                    f"plan={token} count={len(pending)}")
            await db.commit()
            await db.execute(text("BEGIN IMMEDIATE"))
            db.expire_all()
            await db.refresh(device)
            await db.refresh(cfg)
            target = Target(cfg, args.sql_host, args.sql_database, args.sql_table)
            pending, _, current = await plan(db, device, rows, target)
            check(current == token and device.host == args.controller and device.name == NAME
                  and device.is_active and device.model == MODEL and device.door_count == 4,
                  "Changes detected after approval")
            await apply(db, device, pending, target, token)
            print(f"verified={len(pending)}")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    parser = argparse.ArgumentParser()
    for flag in ("server", "database", "controller", "sql-host", "sql-database", "sql-table"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--apply", metavar="PREVIEW_SHA256")
    for flag in ("maintenance", "history-verified", "backup-verified"):
        parser.add_argument("--" + flag, action="store_true")
    try:
        asyncio.run(run(parser.parse_args()))
    except Stop as exc:
        raise SystemExit(str(exc))
    except Exception as exc:
        raise SystemExit(type(exc).__name__ + ": stopped. Check SQL and audit before retry.")

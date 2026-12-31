"""Read-only planner. Inputs stay in the authorized application process."""

from collections import Counter
from datetime import datetime, timedelta, timezone


VN = timezone(timedelta(hours=7))


def preview(device, events, *, expected_host, start, end, eligible, sql_keys, web_keys, web_serials):
    """Return counts only. Keys are (canonical Person ID, aware VN second).

    eligible(raw_id, time) must return a unique, active, valid Person ID or None.
    sql_keys and web_keys cover ALL sources, not just this door.
    """
    if (device.name, device.host, device.model) != (
        "A.MF2.F1.8", expected_host, "DS-K2604T"
    ):
        raise ValueError("Unexpected device")
    if start.tzinfo is None or end.tzinfo is None or start >= end:
        raise ValueError("Invalid time window")
    counts = Counter()
    seen = set()
    serials = {}
    for row in events:
        if (row.get("doorNo"), row.get("major"), row.get("minor")) != (3, 5, 38):
            continue
        stamp = datetime.fromisoformat(row["time"])
        if stamp.tzinfo is None or stamp.microsecond:
            raise ValueError("Expected an offset and whole seconds")
        stamp = stamp.astimezone(VN)
        if not start <= stamp < end:
            continue
        raw = str(row.get("employeeNoString") or row.get("employeeNo") or "").strip()
        serial = str(row.get("serialNo") or "").strip()
        person = eligible(raw, stamp) if raw and raw.strip("0") else None
        if not person or not serial:
            counts["review"] += 1
            continue
        key = person, stamp
        if serials.setdefault(serial, key) != key:
            raise ValueError("Conflicting device serial")
        if key in seen:
            counts["duplicate"] += 1
            continue
        seen.add(key)
        if key in sql_keys:
            counts["in_sql"] += 1
        elif key in web_keys or serial in web_serials:
            counts["review_web"] += 1
        else:
            counts["candidate"] += 1
    return dict(counts)

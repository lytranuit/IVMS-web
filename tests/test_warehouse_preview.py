from datetime import datetime, timedelta
from types import SimpleNamespace

from tools.preview_warehouse_events import VN, preview


def test_preview_only_valid_door_three_and_exclude_other_sources():
    device = SimpleNamespace(name="A.MF2.F1.8", host="example.invalid", model="DS-K2604T")
    start = datetime(2026, 12, 21, tzinfo=VN)
    row = dict(major=5, minor=38, doorNo=3, time=start.isoformat(),
               employeeNoString="001", serialNo=7)
    rows = [row, dict(row, serialNo=8), dict(row, doorNo=2), dict(row, minor=21),
            dict(row, minor=39), dict(row, employeeNoString="002", serialNo=9)]
    opts = dict(expected_host=device.host, start=start, end=start + timedelta(days=1),
                eligible=lambda raw, at: "1" if raw == "001" else None,
                web_keys=set(), web_serials=set())
    assert preview(device, rows, sql_keys=set(), **opts) == {
        "candidate": 1, "duplicate": 1, "review": 1}
    assert preview(device, rows, sql_keys={("1", start)}, **opts) == {
        "in_sql": 1, "duplicate": 1, "review": 1}

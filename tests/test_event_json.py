import json
from unittest.mock import AsyncMock

import pytest

from app.adapters.event_json import load_event_json
from app.adapters.hikvision_adapter import HikvisionAdapter
from app.services.event_service import ingest_raw_event_record


def test_preserve_strings_and_reject_unrelated_damage():
    assert load_event_json(r'{"note":"a\",}b,]",}') == {"note": 'a",}b,]'}
    with pytest.raises(json.JSONDecodeError):
        load_event_json('{"minor":, "doorNo":3}')


@pytest.mark.asyncio
async def test_short_pages_with_trailing_commas_replay_once(db, monkeypatch):
    adapter = HikvisionAdapter(use_shared_pool=False)
    monkeypatch.setattr(adapter, "get_event_capabilities",
                        AsyncMock(return_value={"supported": True, "max_results": 30}))
    positions = []

    async def request(method, path, content, **kwargs):
        pos = content["AcsEventCond"]["searchResultPosition"]
        positions.append(pos)
        state = "MORE" if pos == 0 else "OK"
        item = dict(major=5, minor=38, doorNo=3, employeeNoString="123",
                    time=f"2026-12-21T14:37:4{pos}+07:00", serialNo=100 + pos)
        body = dict(AcsEvent=dict(totalMatches=2, responseStatusStrg=state, InfoList=[item]))
        return 200, json.dumps(body).replace("}]", ",\r\n}]")

    monkeypatch.setattr(adapter, "_request", request)
    for first in (True, False):
        rows = await adapter.fetch_events_raw()
        assert len(rows) == 2
        for row in rows:
            event = await ingest_raw_event_record(db, None, row, person_index=({}, {}))
            assert (event is not None) == first
            if first:
                assert event.event_type == "ACCESS_GRANTED"
    assert positions == [0, 1, 0, 1]

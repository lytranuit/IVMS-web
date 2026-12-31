"""Decode Hikvision events without changing quoted values."""

import json
import re


_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|,\s*(?=[}\]])')


def load_event_json(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        # DS-K2604T can emit a comma after the final field of each event.
        if text[exc.pos:exc.pos + 1] not in ("}", "]"):
            raise
        cleaned = _TOKEN.sub(lambda m: "" if m[0].startswith(",") else m[0], text)
        return json.loads(cleaned)

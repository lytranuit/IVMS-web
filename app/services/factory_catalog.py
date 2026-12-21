"""Dynamic site catalog loader (devices, areas, door labels, ISAPI door matching & Access Groups).

All site-specific device IPs, credentials, serial numbers, areas, and access groups are loaded
externally from the gitignored JSON file configured by `settings.factory_seed_file`
(default: `config/factory_seed.local.json`).

When no local seed file exists (e.g., fresh clone, CI, or unit tests), all collections default
to empty lists/dicts with zero hardcoded factory data.
"""

from __future__ import annotations

import json
import logging
import re
import unicodedata
from pathlib import Path
from typing import Any

from app.core.config import settings

logger = logging.getLogger("hik-access")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

AUTH_ERROR_MESSAGE = (
    "HTTP 401 — Sai mật khẩu hoặc tài khoản đang bị tạm khóa "
    "(Circuit Breaker đã tạm dừng tự động kết nối; sửa mật khẩu hoặc bấm Kiểm tra kết nối để mở lại)"
)

AREA_NAMES: list[str] = []
DISMANTLED_HOSTS: set[str] = set()
DEFAULT_DEVICES: list[dict[str, Any]] = []
FACTORY_DOORS_MARKDOWN: str = ""
STANDARD_ACCESS_GROUPS: list[dict[str, Any]] = []
AREA_ACCESS_GROUPS: list[dict[str, Any]] = STANDARD_ACCESS_GROUPS
ISAPI_DOOR_RULES: dict[str, Any] = {}

DOOR_EXACT_CATALOG: dict[str, dict[str, str]] = {}
DOOR_CODE_CATALOG: dict[str, dict[str, str]] = {}
DOOR_ALIAS_CATALOG: dict[str, list[dict[str, str]]] = {}
DOOR_ROOM_CATALOG: dict[str, dict[str, str]] = {}


def _door(code: str, name: str, room_no: str = "", area: str = "", isapi_door_name: str = "") -> dict[str, str]:
    d = {"code": code, "name": name, "room_no": room_no, "area": area}
    if isapi_door_name:
        d["isapi_door_name"] = isapi_door_name
    return d


def format_door_label(entry: dict[str, Any] | None, door_no: int) -> str:
    """Format a human-readable door label such as 'Cửa 1: DOOR.01 — Main Entrance (101)'."""
    if not isinstance(entry, dict):
        return f"Cửa {door_no}"
    code = str(entry.get("code") or "").strip()
    name = str(entry.get("name") or "").strip()
    room_no = str(entry.get("room_no") or "").strip()
    parts: list[str] = []
    if code and name:
        parts.append(f"{code} — {name}")
    elif code:
        parts.append(code)
    elif name:
        parts.append(name)
    if room_no and room_no not in (name or ""):
        parts.append(f"({room_no})")
    if not parts:
        return f"Cửa {door_no}"
    return f"Cửa {door_no}: {' '.join(parts)}"


def parse_door_labels(raw: str | dict | None) -> dict[str, dict[str, str]]:
    """Normalize Device.door_labels JSON text or dict into {'1': {code, name, room_no, area, isapi_door_name}}."""
    if not raw:
        return {}
    obj = raw
    if isinstance(raw, str):
        try:
            obj = json.loads(raw)
        except Exception:
            return {}
    if not isinstance(obj, dict):
        return {}
    out: dict[str, dict[str, str]] = {}
    for k, v in obj.items():
        key = str(k).strip()
        if not key:
            continue
        if isinstance(v, str):
            out[key] = {
                "code": "",
                "name": v.strip(),
                "room_no": "",
                "area": "",
                "isapi_door_name": "",
            }
        elif isinstance(v, dict):
            entry: dict[str, Any] = {
                "code": str(v.get("code") or "").strip(),
                "name": str(v.get("name") or "").strip(),
                "room_no": str(v.get("room_no") or "").strip(),
                "area": str(v.get("area") or "").strip(),
                "isapi_door_name": str(v.get("isapi_door_name") or "").strip(),
            }
            if v.get("custom"):
                entry["custom"] = True
            out[key] = entry
    return out


def dump_door_labels(labels: dict[str, Any] | str | None) -> str | None:
    if labels is None:
        return None
    parsed = parse_door_labels(labels)
    compact: dict[str, dict[str, Any]] = {}
    for ch, entry in parsed.items():
        item: dict[str, Any] = {
            "code": entry["code"],
            "name": entry["name"],
            "room_no": entry["room_no"],
            "area": entry["area"],
        }
        if entry.get("isapi_door_name"):
            item["isapi_door_name"] = entry["isapi_door_name"]
        if entry.get("custom"):
            item["custom"] = True
        compact[ch] = item
    return json.dumps(compact, ensure_ascii=False)


def _normalize_code(code: str) -> str:
    """Normalize a door code like 'R.COR.08', 'R.COR.8', or 'DOOR.01 (Note)' for matching."""
    c = re.sub(r"\s*\([^)]*\)", "", code or "")
    c = re.sub(r"\s+", "", c.upper())
    c = re.sub(r"^R\.MF\.(\d+)\.", r"R.MF\1.", c)
    c = re.sub(r"\.0+(\d)", r".\1", c)
    return c


def _strip_vietnamese(text: str) -> str:
    """Fold diacritics to uppercase ASCII for fuzzy ISAPI keyword matching."""
    s = unicodedata.normalize("NFD", (text or "").replace("đ", "d").replace("Đ", "D"))
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
    return re.sub(r"\s+", " ", s).strip().upper()


def _code_aliases(code: str) -> list[str]:
    """Return normalized door code plus floorless variant (e.g. R.A.F1.10 -> R.A.10)."""
    norm = _normalize_code(code)
    if not norm:
        return []
    aliases = [norm]
    no_f1 = re.sub(r"\.F1\.", ".", norm)
    if no_f1 != norm and no_f1 not in aliases:
        aliases.append(no_f1)
    return aliases


def _split_outside_parens(raw: str) -> list[str]:
    """Split a comma-separated string while keeping commas inside (...) intact."""
    out: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in raw or "":
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            tok = "".join(buf).strip()
            if tok:
                out.append(tok)
            buf = []
        else:
            buf.append(ch)
    tok = "".join(buf).strip()
    if tok:
        out.append(tok)
    return out


def parse_access_points(raw: str) -> list[dict[str, str]]:
    """Parse an AccessPoints cell into ordered [{'code': ..., 'room_no': ...}] entries.

    Supports:
    - Simple lists: 'DOOR.1, DOOR.2'
    - Room annotations: 'DOOR.3 (1004), DOOR.9 (1013)'
    - Numeric ranges: 'DOOR.F1.5..8 (1046, 1038, 1033, 1025)'
    """
    refs: list[dict[str, str]] = []
    for tok in _split_outside_parens(raw):
        m_range = re.match(r"^([A-Za-z0-9.]+?\.)(\d+)\.\.(\d+)(?:\s*\(([^)]*)\))?$", tok)
        if m_range:
            prefix, start_s, end_s, rooms_s = m_range.groups()
            start_n, end_n = int(start_s), int(end_s)
            step = 1 if end_n >= start_n else -1
            nums = list(range(start_n, end_n + step, step))
            rooms = [r.strip() for r in (rooms_s or "").split(",") if r.strip()]
            for idx, num in enumerate(nums):
                rno = rooms[idx] if idx < len(rooms) else ""
                refs.append({"code": f"{prefix}{num}", "room_no": rno})
            continue
        m_single = re.match(r"^([^\s(]+)(?:\s*\(([^)]*)\))?$", tok)
        if m_single:
            code = m_single.group(1).strip()
            room_no = (m_single.group(2) or "").strip()
            if code:
                refs.append({"code": code, "room_no": room_no})
    return refs


def parse_doors_markdown(markdown_text: str) -> list[dict[str, Any]]:
    """Parse a Doors Markdown table into Access Group specs ordered ascending by `stt`."""
    lines = [ln.strip() for ln in (markdown_text or "").splitlines() if ln.strip().startswith("|")]
    if len(lines) < 3:
        return []

    headers = [c.strip() for c in lines[0].strip("|").split("|")]
    specs: list[dict[str, Any]] = []
    for ln in lines[2:]:
        cols = [c.strip() for c in ln.strip("|").split("|")]
        if len(cols) < len(headers):
            cols.extend([""] * (len(headers) - len(cols)))
        row = dict(zip(headers, cols))
        raw_name = (row.get("Name") or "").strip()
        if not raw_name:
            continue
        name_parts = re.split(r"<br\s*/?>", raw_name, maxsplit=1, flags=re.I)
        vi_name = name_parts[0].strip()
        en_name = name_parts[1].strip() if len(name_parts) > 1 else ""
        if not vi_name:
            continue

        try:
            source_id = int(row.get("Id") or 0)
        except ValueError:
            source_id = 0
        try:
            stt = int(row.get("stt") or 0)
        except ValueError:
            stt = 0
        is_active = str(row.get("IsActive") or "1").strip().lower() in ("1", "true", "yes")
        maphong = (row.get("MAPHONG") or "").strip()
        approver_id = (row.get("ApproverId") or "").strip()
        owner_dept = (row.get("OwnerDepartment") or "").strip()
        access_points_raw = (row.get("AccessPoints") or "").strip()
        door_refs = parse_access_points(access_points_raw)

        meta_parts = [f"STT {stt}"]
        if owner_dept:
            meta_parts.append(f"Bộ phận: {owner_dept}")
        if maphong:
            meta_parts.append(f"Mã phòng: {maphong}")
        meta_prefix = f"[{' | '.join(meta_parts)}]"
        if en_name:
            description = f"{meta_prefix} {en_name} — Cửa: {access_points_raw}"
        else:
            description = f"{meta_prefix} Cửa: {access_points_raw}"

        specs.append({
            "source_id": source_id,
            "stt": stt,
            "name": vi_name,
            "name_en": en_name,
            "description": description,
            "is_active": is_active,
            "maphong": maphong,
            "approver_id": approver_id,
            "owner_department": owner_dept,
            "access_points": access_points_raw,
            "door_refs": door_refs,
            "door_codes": [d["code"] for d in door_refs],
        })

    specs.sort(key=lambda item: (item["stt"], item["source_id"]))
    return specs


def load_doors_markdown(path: str | Path) -> list[dict[str, Any]]:
    """Read and parse a Doors Markdown table file from disk."""
    content = Path(path).read_text(encoding="utf-8-sig")
    return parse_doors_markdown(content)


def _rebuild_door_indexes() -> None:
    DOOR_EXACT_CATALOG.clear()
    DOOR_CODE_CATALOG.clear()
    DOOR_ALIAS_CATALOG.clear()
    DOOR_ROOM_CATALOG.clear()
    for dev in DEFAULT_DEVICES:
        for _ch, info in parse_door_labels(dev.get("door_labels")).items():
            if info.get("code"):
                exact = info["code"].strip().upper()
                DOOR_EXACT_CATALOG.setdefault(exact, dict(info))
                norm = _normalize_code(info["code"])
                DOOR_CODE_CATALOG.setdefault(norm, dict(info))
                for alias in _code_aliases(info["code"]):
                    DOOR_ALIAS_CATALOG.setdefault(alias, []).append(dict(info))
            if info.get("room_no"):
                DOOR_ROOM_CATALOG[info["room_no"]] = dict(info)


def resolve_seed_path(seed_path: str | Path | None = None) -> Path | None:
    raw = str(seed_path if seed_path is not None else (settings.factory_seed_file or "")).strip()
    if not raw:
        return None
    p = Path(raw)
    if not p.is_absolute():
        p = PROJECT_ROOT / p
    return p


def apply_seed_data(data: dict[str, Any] | None) -> None:
    """Populate module-level catalog collections in-place from a parsed seed dict."""
    global FACTORY_DOORS_MARKDOWN
    payload = data if isinstance(data, dict) else {}

    AREA_NAMES[:] = [str(a).strip() for a in (payload.get("area_names") or []) if str(a).strip()]
    DISMANTLED_HOSTS.clear()
    for h in payload.get("dismantled_hosts") or []:
        hs = str(h).strip()
        if hs:
            DISMANTLED_HOSTS.add(hs)

    DEFAULT_DEVICES[:] = [dict(d) for d in (payload.get("devices") or []) if isinstance(d, dict)]
    ISAPI_DOOR_RULES.clear()
    if isinstance(payload.get("isapi_door_rules"), dict):
        ISAPI_DOOR_RULES.update(payload["isapi_door_rules"])

    md = str(payload.get("doors_markdown") or "")
    FACTORY_DOORS_MARKDOWN = md
    STANDARD_ACCESS_GROUPS[:] = parse_doors_markdown(md) if md.strip() else []
    _rebuild_door_indexes()


def reload_factory_catalog(seed_path: str | Path | None = None) -> bool:
    """Reload catalog from local JSON seed file. Returns True if loaded, False if absent/empty."""
    path = resolve_seed_path(seed_path)
    if path is None or not path.is_file():
        apply_seed_data(None)
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as e:
        logger.warning("Failed to load factory seed file %s: %s", path, e)
        apply_seed_data(None)
        return False
    apply_seed_data(data)
    logger.info(
        "Loaded site catalog from %s (devices=%d, areas=%d, groups=%d)",
        path.name, len(DEFAULT_DEVICES), len(AREA_NAMES), len(STANDARD_ACCESS_GROUPS),
    )
    return True


def _match_keyword_rule(rule: dict[str, Any], folded: str, host: str) -> dict[str, str] | None:
    req_host = str(rule.get("host") or "").strip()
    if req_host and host != req_host:
        return None
    if "contains" in rule and str(rule["contains"]).upper() not in folded:
        return None
    if "contains_any" in rule and not any(str(tok).upper() in folded for tok in rule["contains_any"]):
        return None
    if "also_contains" in rule and str(rule["also_contains"]).upper() not in folded:
        return None
    if "also_contains_any" in rule and not any(str(tok).upper() in folded for tok in rule["also_contains_any"]):
        return None
    if "regex" in rule and not re.search(str(rule["regex"]), folded):
        return None
    if "exact_or_prefix" in rule:
        pref = str(rule["exact_or_prefix"]).upper()
        if not (re.fullmatch(re.escape(pref), folded) or folded.startswith(pref)):
            return None
    if "exclude_any" in rule and any(str(tok).upper() in folded for tok in rule["exclude_any"]):
        return None

    rno = str(rule.get("room_no") or "").strip()
    if rno and rno in DOOR_ROOM_CATALOG:
        return dict(DOOR_ROOM_CATALOG[rno])
    exact_code = str(rule.get("exact_code") or "").strip().upper()
    if exact_code and exact_code in DOOR_EXACT_CATALOG:
        return dict(DOOR_EXACT_CATALOG[exact_code])
    return None


def match_isapi_door_name(raw_name: str, device_host: str | None = None) -> dict[str, str] | None:
    """Match a live ISAPI doorName string against the currently loaded site door catalog."""
    text = (raw_name or "").strip()
    if not text:
        return None
    folded = _strip_vietnamese(text)
    if folded in ("NA", "N/A", "NONE", "SPARE", "DU PHONG", "EMPTY"):
        return None
    host = (device_host or "").strip()

    # Priority 1: explicit unique room_no match
    for rno, entry in DOOR_ROOM_CATALOG.items():
        if rno and rno in text:
            m_code = re.search(r"\b[A-Z][A-Z0-9]*(?:\.[A-Z0-9]+){1,4}\b", text, re.I)
            if m_code:
                norm_m = _normalize_code(m_code.group(0))
                if norm_m in DOOR_CODE_CATALOG and DOOR_CODE_CATALOG[norm_m].get("room_no") == rno:
                    return dict(DOOR_CODE_CATALOG[norm_m])
            return dict(entry)

    # Priority 2: optional site-specific keyword rules from local JSON seed
    for rule in ISAPI_DOOR_RULES.get("keyword_room_rules") or []:
        if isinstance(rule, dict):
            hit = _match_keyword_rule(rule, folded, host)
            if hit is not None:
                return hit

    # Priority 3: explicit door code pattern (e.g. R.QC.1, DOOR.01, R.MF1.F1.10)
    m = re.search(r"\b[A-Z][A-Z0-9]*(?:\.[A-Z0-9]+){1,4}\b", text, re.I)
    if m:
        raw_tok = m.group(0).upper()
        norm = _normalize_code(raw_tok)

        overrides = ISAPI_DOOR_RULES.get("code_room_overrides") or {}
        if norm in overrides and overrides[norm] in DOOR_ROOM_CATALOG:
            return dict(DOOR_ROOM_CATALOG[overrides[norm]])

        disamb = (ISAPI_DOOR_RULES.get("code_disambiguation") or {}).get(norm)
        if isinstance(disamb, dict):
            triggers = [str(t).upper() for t in (disamb.get("alt_triggers") or [])]
            alt_rno = str(disamb.get("alt_room_no") or "")
            def_rno = str(disamb.get("default_room_no") or "")
            if any(t in folded or t == raw_tok for t in triggers) and alt_rno in DOOR_ROOM_CATALOG:
                return dict(DOOR_ROOM_CATALOG[alt_rno])
            if def_rno in DOOR_ROOM_CATALOG:
                return dict(DOOR_ROOM_CATALOG[def_rno])

        rewrites = ISAPI_DOOR_RULES.get("code_prefix_rewrites") or {}
        if norm in rewrites:
            norm = _normalize_code(str(rewrites[norm]))

        if raw_tok in DOOR_EXACT_CATALOG:
            return dict(DOOR_EXACT_CATALOG[raw_tok])
        if norm in DOOR_CODE_CATALOG:
            return dict(DOOR_CODE_CATALOG[norm])
        alias_hits = DOOR_ALIAS_CATALOG.get(norm) or []
        if len(alias_hits) == 1:
            return dict(alias_hits[0])
        if len(alias_hits) > 1:
            for item in alias_hits:
                if item.get("room_no") and item["room_no"] in text:
                    return dict(item)
    return None


# Initial load from settings.factory_seed_file (no-op if file does not exist)
reload_factory_catalog()

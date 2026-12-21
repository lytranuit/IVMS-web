import asyncio
import logging
import re
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.device import Device
from app.models.person import Person, PersonCard
from app.models.person_folder import PersonFolder
from app.services import access_group_service, device_service, folder_service, person_service

logger = logging.getLogger("hik-access")


def parse_user_door_rights(user_dict: dict[str, Any], max_doors: int = 0) -> tuple[list[int], str]:
    """Parse doorRight ('2,3') and RightPlan ([{'doorNo': 2, 'planTemplateNo': '1'}]) from Hikvision UserInfo."""
    doors: set[int] = set()
    plan_template = "1"
    saw_zero_plan = False

    door_right = user_dict.get("doorRight")
    if isinstance(door_right, int) and door_right >= 1:
        doors.add(door_right)
    elif isinstance(door_right, str) and door_right.strip():
        for tok in re.split(r"[,;\s]+", door_right.strip()):
            if tok.isdigit():
                val = int(tok)
                if val >= 1:
                    doors.add(val)

    right_plan = user_dict.get("RightPlan")
    if isinstance(right_plan, dict):
        right_plan = [right_plan]
    if isinstance(right_plan, list):
        for rp in right_plan:
            if not isinstance(rp, dict):
                continue
            try:
                dno = int(rp.get("doorNo") or 0)
            except (TypeError, ValueError):
                dno = 0
            pno = str(rp.get("planTemplateNo") or "").strip()
            if pno == "0":
                saw_zero_plan = True
                continue
            if dno >= 1:
                doors.add(dno)
            if pno:
                plan_template = pno

    valid = user_dict.get("Valid") if isinstance(user_dict.get("Valid"), dict) else {}
    valid_enabled = valid.get("enable", True) is not False

    if max_doors > 1:
        doors = {d for d in doors if 1 <= d <= max_doors}
    elif max_doors == 1:
        doors = {d for d in doors if d == 1}
        if not doors and valid_enabled and not saw_zero_plan:
            # Single-door terminal (e.g. DS-K1T320MFWX): existing enabled user defaults to door 1
            doors = {1}
    else:
        # Attendance terminal (door_count == 0): existing enabled user maps to logical door 1
        doors = {d for d in doors if d == 1}
        if not doors and valid_enabled and not saw_zero_plan:
            doors = {1}

    return sorted(doors), plan_template


def build_access_groups_from_rights(
    emp_rights: dict[str, set[tuple[int, int]]],
    emp_plans: dict[str, str],
    device_name_map: dict[int, str],
    emp_folder_map: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Group employees who share the exact same (device_id, door_no) permission set into Access Groups."""
    emp_folder_map = emp_folder_map or {}
    buckets: dict[tuple[tuple[tuple[int, int], ...], str], list[str]] = {}
    for emp_no, door_set in emp_rights.items():
        if not door_set:
            continue
        sig = (tuple(sorted(door_set)), emp_plans.get(emp_no, "1") or "1")
        buckets.setdefault(sig, []).append(emp_no)

    ordered = sorted(buckets.items(), key=lambda kv: (-len(kv[1]), len(kv[0][0])))
    proposed: list[dict[str, Any]] = []
    used_names: set[str] = set()

    for idx, ((door_tuple, plan_no), members) in enumerate(ordered, start=1):
        members_sorted = sorted(members)
        by_dev: dict[str, list[int]] = {}
        doors_list: list[dict[str, Any]] = []
        for did, dno in door_tuple:
            dname = device_name_map.get(did, f"Dev#{did}")
            by_dev.setdefault(dname, []).append(dno)
            doors_list.append({"device_id": did, "device_name": dname, "door_no": dno})

        dev_chunks = [f"{dn}(C{','.join(str(x) for x in sorted(dnos))})" for dn, dnos in sorted(by_dev.items())]
        if len(dev_chunks) <= 3:
            door_summary = " + ".join(dev_chunks)
        else:
            door_summary = f"{dev_chunks[0]} + {dev_chunks[1]} (+{len(dev_chunks) - 2} TB, {len(door_tuple)} cửa)"

        folder_counts: dict[str, int] = {}
        for emp in members_sorted:
            fname = (emp_folder_map.get(emp) or "").strip()
            if fname and fname != folder_service.DEFAULT_FOLDER_NAME:
                folder_counts[fname] = folder_counts.get(fname, 0) + 1
        matched_folder = None
        if folder_counts:
            top_folder, top_cnt = max(folder_counts.items(), key=lambda kv: kv[1])
            if top_cnt / max(1, len(members_sorted)) >= 0.8:
                matched_folder = top_folder

        if matched_folder:
            base_name = f"{matched_folder} - {door_summary}"
        else:
            base_name = f"Nhóm #{idx}: {door_summary}"
        base_name = base_name[:120]
        final_name = base_name
        suffix = 2
        while final_name.lower() in used_names:
            final_name = f"{base_name[:112]} ({suffix})"
            suffix += 1
        used_names.add(final_name.lower())

        desc_parts = [f"Nhập từ thiết bị ({len(by_dev)} thiết bị, {len(door_tuple)} cửa, {len(members_sorted)} người)"]
        if matched_folder:
            desc_parts.append(f"Thư mục: {matched_folder}")
        if plan_no != "1":
            desc_parts.append(f"Plan: {plan_no}")

        proposed.append({
            "key": f"grp_{idx}",
            "name": final_name,
            "description": " · ".join(desc_parts),
            "plan_template_no": plan_no,
            "doors": sorted(doors_list, key=lambda x: (x["device_name"], x["door_no"])),
            "door_summary": ", ".join(dev_chunks),
            "member_employee_nos": members_sorted,
            "member_count": len(members_sorted),
            "matched_folder": matched_folder,
        })

    return proposed


def match_persons_to_existing_groups(
    emp_rights: dict[str, set[tuple[int, int]]],
    existing_groups: list[dict[str, Any]],
    existing_member_emps_by_group: dict[int, set[str]] | None = None,
    emp_name_map: dict[str, str] | None = None,
    device_name_map: dict[int, str] | None = None,
) -> dict[str, Any]:
    """Match each person's hardware door rights Doors(P) against each existing Access Group's door set D(G).

    Supports two per-group matching modes (`member_match_mode`):
    - `all_doors` (default, intersection): eligible iff D(G) != empty and D(G) <= Doors(P).
      Partial overlap (D(G) & Doors(P) != empty and not D(G) <= Doors(P)) is reported in statistics ONLY,
      never auto-assigned so applying group G later cannot silently escalate door permissions.
    - `any_door` (union): eligible iff D(G) != empty and bool(D(G) & Doors(P)).
    """
    existing_member_emps_by_group = existing_member_emps_by_group or {}
    emp_name_map = emp_name_map or {}
    device_name_map = device_name_map or {}

    sorted_emps = sorted(emp_rights.items(), key=lambda kv: kv[0])
    assignments: list[dict[str, Any]] = []
    partial_by_group: list[dict[str, Any]] = []

    groups_with_doors = 0
    total_assignments = 0
    new_assignments = 0
    already_assigned = 0
    unique_matched_persons: set[str] = set()
    total_partial_pairs = 0
    partial_unique_persons: set[str] = set()

    for g in existing_groups:
        gid = int(g["group_id"])
        gname = str(g["group_name"])
        g_doors: set[tuple[int, int]] = set(g.get("doors") or set())
        if not g_doors:
            continue
        match_mode = str(g.get("member_match_mode") or "all_doors").strip().lower()
        if match_mode not in ("all_doors", "any_door"):
            match_mode = "all_doors"
        groups_with_doors += 1

        already_set = existing_member_emps_by_group.get(gid, set())
        matched_emps: list[str] = []
        group_new = 0
        group_existing = 0
        group_partials: list[dict[str, Any]] = []

        for emp_no, p_doors in sorted_emps:
            if not p_doors:
                continue
            is_match = bool(g_doors.intersection(p_doors)) if match_mode == "any_door" else g_doors.issubset(p_doors)
            if is_match:
                matched_emps.append(emp_no)
                unique_matched_persons.add(emp_no)
                if emp_no in already_set:
                    group_existing += 1
                else:
                    group_new += 1
            else:
                inter = g_doors.intersection(p_doors)
                if inter:
                    total_partial_pairs += 1
                    partial_unique_persons.add(emp_no)
                    missing = sorted(g_doors - p_doors)
                    group_partials.append({
                        "employee_no": emp_no,
                        "full_name": emp_name_map.get(emp_no, ""),
                        "matched_doors": len(inter),
                        "required_doors": len(g_doors),
                        "missing_doors": [
                            f"{device_name_map.get(did, f'Dev#{did}')}:C{dno}"
                            for did, dno in missing
                        ],
                    })

        if matched_emps:
            total_assignments += len(matched_emps)
            new_assignments += group_new
            already_assigned += group_existing
            assignments.append({
                "group_id": gid,
                "group_name": gname,
                "member_match_mode": match_mode,
                "door_count": len(g_doors),
                "matched_employee_nos": matched_emps,
                "matched_count": len(matched_emps),
                "new_members_count": group_new,
                "existing_members_count": group_existing,
                "partial_count": len(group_partials),
            })

        if group_partials:
            partial_by_group.append({
                "group_id": gid,
                "group_name": gname,
                "door_count": len(g_doors),
                "partial_count": len(group_partials),
                "samples": group_partials[:15],
            })

    return {
        "assignments": assignments,
        "partial_matches": {
            "total_pairs": total_partial_pairs,
            "unique_persons": len(partial_unique_persons),
            "groups_affected": len(partial_by_group),
            "by_group": partial_by_group,
        },
        "stats": {
            "total_existing_groups": len(existing_groups),
            "groups_with_doors": groups_with_doors,
            "groups_matched": len(assignments),
            "total_assignments": total_assignments,
            "new_assignments": new_assignments,
            "already_assigned": already_assigned,
            "unique_persons_matched": len(unique_matched_persons),
            "partial_pairs": total_partial_pairs,
            "partial_unique_persons": len(partial_unique_persons),
            "partial_groups_affected": len(partial_by_group),
        },
    }


async def preview_import_from_devices(
    db: AsyncSession,
    device_ids: list[int] | None = None,
    include_ta_devices: bool = True,
) -> dict[str, Any]:
    """Read-only ISAPI scan across active Hikvision devices to preview Persons, Cards, and Access Groups."""
    query = select(Device).where(Device.is_active.is_(True)).order_by(Device.name)
    if device_ids:
        query = query.where(Device.id.in_(device_ids))
    devices = list((await db.execute(query)).scalars().all())
    if not devices:
        raise ValueError("Không có thiết bị hoạt động nào để quét.")

    sem = asyncio.Semaphore(6)

    async def scan_one(dev: Device) -> dict[str, Any]:
        async with sem:
            if (getattr(dev, "status", None) or "").lower() == "auth_error":
                return {
                    "device": dev,
                    "ok": False,
                    "auth_error": True,
                    "users": [],
                    "cards": [],
                    "error": dev.last_error or "HTTP 401 (auth_error — bỏ qua quét)",
                }
            adapter = device_service.adapter_for_device(dev)
            try:
                users = await asyncio.wait_for(adapter.fetch_persons(), timeout=60.0)
                if getattr(adapter, "auth_failed", False):
                    device_service.mark_device_auth_error(dev)
                    return {
                        "device": dev,
                        "ok": False,
                        "auth_error": True,
                        "users": [],
                        "cards": [],
                        "error": dev.last_error,
                    }
                fetch_err = getattr(adapter, "last_error", None)
                if fetch_err and not users:
                    return {
                        "device": dev,
                        "ok": False,
                        "auth_error": False,
                        "users": [],
                        "cards": [],
                        "error": fetch_err,
                    }
                try:
                    cards = await asyncio.wait_for(adapter.fetch_cards(), timeout=45.0)
                except Exception:
                    cards = []
                return {"device": dev, "ok": True, "auth_error": False, "users": users, "cards": cards, "error": fetch_err}
            except Exception as e:
                if getattr(adapter, "auth_failed", False):
                    device_service.mark_device_auth_error(dev)
                return {"device": dev, "ok": False, "auth_error": bool(getattr(adapter, "auth_failed", False)), "users": [], "cards": [], "error": str(e) or type(e).__name__}

    scan_results = await asyncio.gather(*(scan_one(d) for d in devices))

    existing_persons = list((await db.execute(select(Person))).scalars().all())
    existing_emp_set = {p.employee_no for p in existing_persons}
    pid_to_emp = {p.id: p.employee_no for p in existing_persons}
    folders = list((await db.execute(select(PersonFolder))).scalars().all())
    folder_name_by_id = {f.id: f.name for f in folders}
    emp_folder_map = {
        p.employee_no: folder_name_by_id.get(p.folder_id, "")
        for p in existing_persons
        if p.folder_id and p.folder_id in folder_name_by_id
    }

    scanned_devices: list[dict[str, Any]] = []
    emp_rights: dict[str, set[tuple[int, int]]] = {}
    emp_plans: dict[str, str] = {}
    discovered_persons: dict[str, dict[str, Any]] = {}
    all_db_devices = list((await db.execute(select(Device))).scalars().all())
    device_name_map = {d.id: d.name for d in all_db_devices}
    for d in devices:
        device_name_map[d.id] = d.name

    for sr in scan_results:
        dev: Device = sr["device"]
        users: list[dict] = sr["users"]
        cards: list[dict] = sr["cards"]
        is_ta = dev.door_count <= 0

        scanned_devices.append({
            "device_id": dev.id,
            "device_name": dev.name,
            "host": dev.host,
            "model": dev.model,
            "door_count": dev.door_count,
            "is_ta": is_ta,
            "included_in_groups": (not is_ta) or include_ta_devices,
            "ok": sr["ok"],
            "users_found": len(users),
            "cards_found": len(cards),
            "error": sr["error"],
        })
        if not sr["ok"]:
            continue

        cards_by_emp: dict[str, list[str]] = {}
        for c in cards:
            eno = str(c.get("employeeNo") or "").strip()[:32]
            cno = str(c.get("cardNo") or "").strip()[:32]
            if eno and cno:
                cards_by_emp.setdefault(eno, [])
                if cno not in cards_by_emp[eno]:
                    cards_by_emp[eno].append(cno)

        for u in users:
            emp_no = str(u.get("employeeNo") or "").strip()[:32]
            if not emp_no:
                continue
            name = (u.get("name") or "").strip() or f"User {emp_no}"
            gender = u.get("gender") if u.get("gender") in ("male", "female") else None
            valid = u.get("Valid") if isinstance(u.get("Valid"), dict) else {}
            enabled = valid.get("enable", True)
            v_start = valid.get("beginTime")
            v_end = valid.get("endTime")

            p_rec = discovered_persons.get(emp_no)
            if p_rec is None:
                p_rec = {
                    "employee_no": emp_no,
                    "full_name": name,
                    "cards": [],
                    "gender": gender,
                    "status": "active" if enabled else "inactive",
                    "validity_start": v_start,
                    "validity_end": v_end,
                    "already_in_db": emp_no in existing_emp_set,
                }
                discovered_persons[emp_no] = p_rec
            else:
                if name and (not p_rec["full_name"] or p_rec["full_name"].startswith("User ")):
                    p_rec["full_name"] = name
                if gender and not p_rec["gender"]:
                    p_rec["gender"] = gender
            for cno in cards_by_emp.get(emp_no, []):
                if cno not in p_rec["cards"]:
                    p_rec["cards"].append(cno)

            if is_ta and not include_ta_devices:
                continue
            doors, plan_no = parse_user_door_rights(u, max_doors=dev.door_count)
            if doors:
                rset = emp_rights.setdefault(emp_no, set())
                for dno in doors:
                    rset.add((dev.id, dno))
                emp_plans.setdefault(emp_no, plan_no)

    # Match discovered hardware door rights against existing Access Groups in DB (no new junk groups!)
    db_groups = list((await db.execute(select(AccessGroup).order_by(AccessGroup.id))).scalars().all())
    db_groups.sort(key=access_group_service._group_sort_key)
    db_group_doors = list((await db.execute(select(AccessGroupDoor))).scalars().all())
    doors_by_gid: dict[int, set[tuple[int, int]]] = {}
    for gd in db_group_doors:
        doors_by_gid.setdefault(gd.access_group_id, set()).add((int(gd.device_id), int(gd.door_no)))

    db_group_members = list((await db.execute(select(AccessGroupMember))).scalars().all())
    existing_member_emps_by_group: dict[int, set[str]] = {}
    for gm in db_group_members:
        eno = pid_to_emp.get(gm.person_id)
        if eno:
            existing_member_emps_by_group.setdefault(gm.access_group_id, set()).add(eno)

    existing_groups_spec = [
        {
            "group_id": g.id,
            "group_name": g.name,
            "doors": doors_by_gid.get(g.id, set()),
            "member_match_mode": access_group_service.resolve_member_match_mode(g),
        }
        for g in db_groups
    ]
    emp_name_map = {emp_no: rec["full_name"] for emp_no, rec in discovered_persons.items()}
    match_res = match_persons_to_existing_groups(
        emp_rights=emp_rights,
        existing_groups=existing_groups_spec,
        existing_member_emps_by_group=existing_member_emps_by_group,
        emp_name_map=emp_name_map,
        device_name_map=device_name_map,
    )
    m_stats = match_res["stats"]

    proposed_groups = build_access_groups_from_rights(
        emp_rights=emp_rights,
        emp_plans=emp_plans,
        device_name_map=device_name_map,
        emp_folder_map=emp_folder_map,
    )
    persons_list = sorted(discovered_persons.values(), key=lambda x: x["employee_no"])
    new_persons_count = sum(1 for p in persons_list if not p["already_in_db"])

    return {
        "status": "preview_ready",
        "scanned_devices": scanned_devices,
        "summary": {
            "devices_scanned": len(scanned_devices),
            "devices_ok": sum(1 for d in scanned_devices if d["ok"]),
            "total_persons_discovered": len(persons_list),
            "new_persons_count": new_persons_count,
            "total_cards_discovered": sum(len(p["cards"]) for p in persons_list),
            "proposed_groups_count": len(proposed_groups),
            "total_existing_groups": m_stats["total_existing_groups"],
            "existing_groups_matched": m_stats["groups_matched"],
            "member_assignments_total": m_stats["total_assignments"],
            "member_assignments_new": m_stats["new_assignments"],
            "unique_persons_matched": m_stats["unique_persons_matched"],
            "partial_matches_count": m_stats["partial_pairs"],
            "partial_groups_affected": m_stats["partial_groups_affected"],
        },
        "preview": {
            "persons": persons_list,
            "cards_count": sum(len(p["cards"]) for p in persons_list),
            "access_groups": proposed_groups,
            "existing_group_assignments": match_res["assignments"],
            "partial_matches": match_res["partial_matches"],
        },
    }


async def commit_device_import(db: AsyncSession, payload: dict[str, Any]) -> dict[str, Any]:
    """Persist previewed persons, cards, existing-group member assignments, and optionally new access groups
    into web SQLite DB ONLY (zero device writes).

    - `assign_existing_groups` defaults to True so discovered persons are mapped into existing
      Access Groups (e.g. the 54 canonical factory groups) when D(G) <= Doors(P).
    - `import_groups` defaults to False so syncing from devices never creates extra junk Access Groups
      unless the admin explicitly opts in.
    """
    import_persons = bool(payload.get("import_persons", True))
    assign_existing_groups = bool(payload.get("assign_existing_groups", True))
    import_groups = bool(payload.get("import_groups", False))
    update_existing_groups = bool(payload.get("update_existing_groups", False))

    persons_created = 0
    persons_updated = 0
    cards_added = 0
    members_assigned = 0
    members_already_present = 0
    existing_groups_touched_set: set[int] = set()
    existing_groups_matched_set: set[int] = set()
    unique_persons_assigned_set: set[int] = set()
    unique_persons_matched_set: set[int] = set()
    groups_created = 0
    groups_updated = 0
    warnings: list[str] = []

    if import_persons:
        for p in payload.get("persons") or []:
            if not isinstance(p, dict):
                continue
            emp_no = str(p.get("employee_no") or "").strip()[:32]
            if not emp_no:
                continue
            full_name = str(p.get("full_name") or "").strip()[:128] or f"User {emp_no}"
            v_start = person_service.parse_datetime_input(p.get("validity_start"))
            v_end = person_service.parse_datetime_input(p.get("validity_end"))

            person = await person_service.get_by_employee_no(db, emp_no)
            if person is None:
                person = Person(
                    employee_no=emp_no,
                    full_name=full_name,
                    gender=p.get("gender") if p.get("gender") in ("male", "female") else None,
                    folder_id=None,
                    status=p.get("status") if p.get("status") in ("active", "inactive") else "active",
                    validity_start=v_start,
                    validity_end=v_end,
                    sync_status="synced",
                    sync_message="Nhập từ thiết bị (chỉ đọc)",
                )
                db.add(person)
                await db.flush()
                await db.refresh(person)
                persons_created += 1
            else:
                changed = False
                if full_name and person.full_name != full_name and not full_name.startswith("User "):
                    person.full_name = full_name
                    changed = True
                if p.get("gender") in ("male", "female") and not person.gender:
                    person.gender = p["gender"]
                    changed = True
                if v_start and not person.validity_start:
                    person.validity_start = v_start
                    changed = True
                if v_end and not person.validity_end:
                    person.validity_end = v_end
                    changed = True
                if changed:
                    persons_updated += 1

            for card_no in p.get("cards") or []:
                cno = str(card_no).strip()[:32]
                if not cno:
                    continue
                existing_card = (await db.execute(
                    select(PersonCard).where(PersonCard.card_no == cno)
                )).scalar_one_or_none()
                if existing_card is None:
                    db.add(PersonCard(person_id=person.id, card_no=cno, card_type="normalCard", note="Nhập từ thiết bị"))
                    await db.flush()
                    cards_added += 1
                elif existing_card.person_id != person.id:
                    warnings.append(f"Thẻ {cno} đã gán cho người khác, bỏ qua cho {emp_no}.")

    if assign_existing_groups and (payload.get("existing_group_assignments") or []):
        all_persons = list((await db.execute(select(Person))).scalars().all())
        emp_to_pid = {p.employee_no: p.id for p in all_persons}
        valid_gids = set((await db.execute(select(AccessGroup.id))).scalars().all())
        existing_pairs: set[tuple[int, int]] = set(
            (int(gid), int(pid))
            for gid, pid in (await db.execute(
                select(AccessGroupMember.access_group_id, AccessGroupMember.person_id)
            )).all()
        )

        for item in payload.get("existing_group_assignments") or []:
            if not isinstance(item, dict):
                continue
            try:
                gid = int(item["group_id"])
            except (KeyError, TypeError, ValueError):
                continue
            if gid not in valid_gids:
                warnings.append(f"Nhóm #{gid} không còn tồn tại, bỏ qua gán thành viên.")
                continue
            emp_list = item.get("matched_employee_nos") or []
            for raw_emp in emp_list:
                emp_no = str(raw_emp or "").strip()[:32]
                pid = emp_to_pid.get(emp_no)
                if pid is None:
                    continue
                existing_groups_matched_set.add(gid)
                unique_persons_matched_set.add(pid)
                pair = (gid, pid)
                if pair in existing_pairs:
                    members_already_present += 1
                    continue
                db.add(AccessGroupMember(access_group_id=gid, person_id=pid))
                existing_pairs.add(pair)
                members_assigned += 1
                existing_groups_touched_set.add(gid)
                unique_persons_assigned_set.add(pid)

        await db.flush()
        if existing_groups_matched_set:
            matched_groups = list((await db.execute(
                select(AccessGroup).where(AccessGroup.id.in_(list(existing_groups_matched_set)))
            )).scalars().all())
            for mg in matched_groups:
                if mg.sync_status != access_group_service.SYNC_STATUS_APPLY_FAILED:
                    mg.sync_status = access_group_service.SYNC_STATUS_ALL_APPLIED
            await db.flush()

    if import_groups:
        all_persons = list((await db.execute(select(Person))).scalars().all())
        emp_to_pid = {p.employee_no: p.id for p in all_persons}
        all_devices = {d.id: d for d in (await db.execute(select(Device))).scalars().all()}

        for g in payload.get("access_groups") or []:
            if not isinstance(g, dict):
                continue
            gname = str(g.get("name") or "").strip()[:128]
            if not gname:
                continue
            plan_no = str(g.get("plan_template_no") or "1").strip()[:16] or "1"
            desc = str(g.get("description") or "").strip() or None

            valid_doors: set[tuple[int, int]] = set()
            for d in g.get("doors") or []:
                try:
                    did = int(d["device_id"])
                    dno = int(d["door_no"])
                except (KeyError, TypeError, ValueError):
                    continue
                dev = all_devices.get(did)
                if dev is None:
                    continue
                max_door = dev.door_count if dev.door_count > 0 else 1
                if 1 <= dno <= max_door:
                    valid_doors.add((did, dno))

            member_pids = sorted({
                emp_to_pid[str(emp_no).strip()]
                for emp_no in (g.get("member_employee_nos") or [])
                if str(emp_no).strip() in emp_to_pid
            })

            existing_grp = (await db.execute(
                select(AccessGroup).where(AccessGroup.name == gname)
            )).scalar_one_or_none()

            if existing_grp is None:
                grp = AccessGroup(
                    name=gname,
                    description=desc,
                    is_active=True,
                    plan_template_no=plan_no,
                )
                db.add(grp)
                await db.flush()
                for did, dno in sorted(valid_doors):
                    db.add(AccessGroupDoor(access_group_id=grp.id, device_id=did, door_no=dno))
                for pid in member_pids:
                    db.add(AccessGroupMember(access_group_id=grp.id, person_id=pid))
                await db.flush()
                groups_created += 1
            elif update_existing_groups:
                existing_grp.description = desc or existing_grp.description
                existing_grp.plan_template_no = plan_no
                if valid_doors:
                    await db.execute(delete(AccessGroupDoor).where(AccessGroupDoor.access_group_id == existing_grp.id))
                    for did, dno in sorted(valid_doors):
                        db.add(AccessGroupDoor(access_group_id=existing_grp.id, device_id=did, door_no=dno))
                if member_pids:
                    existing_m = set((await db.execute(
                        select(AccessGroupMember.person_id).where(AccessGroupMember.access_group_id == existing_grp.id)
                    )).scalars().all())
                    for pid in member_pids:
                        if pid not in existing_m:
                            db.add(AccessGroupMember(access_group_id=existing_grp.id, person_id=pid))
                await db.flush()
                groups_updated += 1
            else:
                warnings.append(f"Nhóm '{gname}' đã tồn tại, bỏ qua.")

    return {
        "status": "ok",
        "persons_created": persons_created,
        "persons_updated": persons_updated,
        "cards_added": cards_added,
        "members_assigned": members_assigned,
        "members_already_present": members_already_present,
        "existing_groups_touched": len(existing_groups_touched_set),
        "existing_groups_matched": len(existing_groups_matched_set),
        "unique_persons_assigned": len(unique_persons_assigned_set),
        "unique_persons_matched": len(unique_persons_matched_set),
        "groups_created": groups_created,
        "groups_updated": groups_updated,
        "warnings": warnings[:50],
    }


async def sync_members_from_devices(
    db: AsyncSession,
    device_ids: list[int] | None = None,
    include_ta_devices: bool = True,
) -> dict[str, Any]:
    """One-step read-only ISAPI scan + DB sync: upsert Persons/Cards and assign members into existing Access Groups."""
    prev = await preview_import_from_devices(
        db,
        device_ids=device_ids,
        include_ta_devices=include_ta_devices,
    )
    commit_res = await commit_device_import(
        db,
        {
            "persons": prev["preview"]["persons"],
            "existing_group_assignments": prev["preview"]["existing_group_assignments"],
            "access_groups": [],
            "import_persons": True,
            "assign_existing_groups": True,
            "import_groups": False,
            "update_existing_groups": False,
        },
    )
    summary = prev["summary"]
    partial = prev["preview"]["partial_matches"]
    return {
        "ok": True,
        "message": (
            f"Đã quét chỉ đọc {summary['devices_ok']}/{summary['devices_scanned']} thiết bị · "
            f"{commit_res['persons_created']} nhân sự mới, {commit_res['persons_updated']} cập nhật, "
            f"{commit_res['cards_added']} thẻ mới · Gán +{commit_res['members_assigned']} lượt thành viên mới "
            f"(tổng {summary['member_assignments_total']} lượt khớp trên {summary['existing_groups_matched']}/{summary['total_existing_groups']} nhóm, "
            f"{summary['unique_persons_matched']} nhân sự)."
        ),
        "summary": summary,
        "scanned_devices": prev["scanned_devices"],
        "partial_matches": partial,
        **commit_res,
    }

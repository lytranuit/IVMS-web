"""Tests for auto-generating the next employee_no when creating a Person."""

import re
import uuid

import httpx
import pytest
from sqlalchemy import delete

from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.person import Person
from app.models.user import User
from app.services import person_service

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _make_user(db, role: str = "ADMIN") -> User:
    u = User(
        username=f"empno_{role.lower()}_{_uid()}",
        password_hash=hash_password("Passw0rd!"),
        role=role,
        is_active=True,
    )
    db.add(u)
    await db.flush()
    return u


def _cookie_headers(user: User) -> tuple[dict[str, str], dict[str, str]]:
    csrf = "csrf_" + _uid()
    return (
        {"access_token": create_access_token({"sub": user.username}), "csrf_token": csrf},
        {"X-CSRF-Token": csrf},
    )


async def _clear_persons(db) -> None:
    await db.execute(delete(Person))
    await db.flush()


# -------------------- Unit tests for generate_next_employee_no --------------------


async def test_generate_next_employee_no_empty_and_sequential(db):
    await _clear_persons(db)

    assert await person_service.generate_next_employee_no(db) == "00000001"

    p1 = await person_service.create_person(db, {"employee_no": "", "full_name": "First Empty"})
    assert p1.employee_no == "00000001"

    p2 = await person_service.create_person(db, {"employee_no": None, "full_name": "Second None"})
    assert p2.employee_no == "00000002"

    p3 = await person_service.create_person(db, {"full_name": "Third Omitted"})
    assert p3.employee_no == "00000003"


async def test_generate_next_employee_no_ignores_accidental_10_digit_card_no(db):
    await _clear_persons(db)
    await person_service.create_person(db, {"employee_no": "00000007", "full_name": "User 7"})
    await person_service.create_person(db, {"employee_no": "00000462", "full_name": "User 462"})
    await person_service.create_person(db, {"employee_no": "2521345382", "full_name": "Mistyped Card"})

    # Must ignore the 10-digit card number and pick 00000463
    assert await person_service.generate_next_employee_no(db) == "00000463"

    p_next = await person_service.create_person(db, {"employee_no": "   ", "full_name": "Auto 463"})
    assert p_next.employee_no == "00000463"
    assert await person_service.generate_next_employee_no(db) == "00000464"


async def test_generate_next_employee_no_fallback_when_only_long_numeric_codes(db):
    await _clear_persons(db)
    await person_service.create_person(db, {"employee_no": "2521345382", "full_name": "Long Only"})

    assert await person_service.generate_next_employee_no(db) == "2521345383"


async def test_generate_next_employee_no_unpadded_numeric_preserved(db):
    await _clear_persons(db)
    await person_service.create_person(db, {"employee_no": "101", "full_name": "User 101"})
    await person_service.create_person(db, {"employee_no": "102", "full_name": "User 102"})

    assert await person_service.generate_next_employee_no(db) == "103"


async def test_generate_next_employee_no_prefixed_and_non_numeric_fallback(db):
    await _clear_persons(db)
    await person_service.create_person(db, {"employee_no": "NV0012", "full_name": "NV 12"})
    await person_service.create_person(db, {"employee_no": "NV0015", "full_name": "NV 15"})

    assert await person_service.generate_next_employee_no(db) == "NV0016"

    await _clear_persons(db)
    await person_service.create_person(db, {"employee_no": "ADMIN", "full_name": "Admin Only"})
    assert await person_service.generate_next_employee_no(db) == "00000001"


async def test_generate_next_employee_no_widens_on_overflow_and_avoids_collision(db):
    await _clear_persons(db)
    await person_service.create_person(db, {"employee_no": "99999999", "full_name": "Max 8 Digits"})
    assert await person_service.generate_next_employee_no(db) == "100000000"

    await person_service.create_person(db, {"employee_no": "100000000", "full_name": "Nine Digits"})
    assert await person_service.generate_next_employee_no(db) == "100000001"


async def test_create_person_concurrency_retry_on_integrity_error(db, monkeypatch):
    await _clear_persons(db)
    await person_service.create_person(db, {"employee_no": "00000462", "full_name": "Existing 462"})

    real_gen = person_service.generate_next_employee_no
    calls = {"count": 0}

    async def flaky_gen(session, exclude=None):
        calls["count"] += 1
        if calls["count"] == 1:
            # Simulate race condition: returns an already-taken employee_no on 1st try
            return "00000462"
        return await real_gen(session, exclude=exclude)

    monkeypatch.setattr(person_service, "generate_next_employee_no", flaky_gen)

    p = await person_service.create_person(db, {"employee_no": "", "full_name": "Race Winner"})
    assert p.employee_no == "00000463"
    assert calls["count"] == 2


# -------------------- API & HTML integration tests --------------------


async def test_api_next_employee_no_and_create_person_auto_and_manual(db):
    await _clear_persons(db)
    admin = await _make_user(db, "ADMIN")
    viewer = await _make_user(db, "VIEWER")

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        admin_cookies, admin_csrf = _cookie_headers(admin)
        viewer_cookies, _ = _cookie_headers(viewer)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            # 1) Empty DB -> 00000001, then POST with empty & None -> 00000001, 00000002
            r_empty = await client.get("/api/v1/persons/next-employee-no", cookies=viewer_cookies)
            assert r_empty.status_code == 200
            assert r_empty.json() == {"next_employee_no": "00000001"}

            r1 = await client.post(
                "/api/v1/persons",
                cookies=admin_cookies,
                headers=admin_csrf,
                json={"employee_no": "", "full_name": "Empty Auto One"},
            )
            assert r1.status_code == 201
            assert r1.json()["employee_no"] == "00000001"

            r2 = await client.post(
                "/api/v1/persons",
                cookies=admin_cookies,
                headers=admin_csrf,
                json={"employee_no": None, "full_name": "Null Auto Two"},
            )
            assert r2.status_code == 201
            assert r2.json()["employee_no"] == "00000002"

            # 2) Seed 00000007, 00000462 and stray 10-digit card 2521345382
            for emp, name in [
                ("00000007", "Factory 7"),
                ("00000462", "Factory 462"),
                ("2521345382", "Card Mistype"),
            ]:
                r_seed = await client.post(
                    "/api/v1/persons",
                    cookies=admin_cookies,
                    headers=admin_csrf,
                    json={"employee_no": emp, "full_name": name},
                )
                assert r_seed.status_code == 201
                assert r_seed.json()["employee_no"] == emp

            r_next = await client.get("/api/v1/persons/next-employee-no", cookies=admin_cookies)
            assert r_next.status_code == 200
            assert r_next.json()["next_employee_no"] == "00000463"

            r_463 = await client.post(
                "/api/v1/persons",
                cookies=admin_cookies,
                headers=admin_csrf,
                json={"employee_no": "", "full_name": "Auto 463"},
            )
            assert r_463.status_code == 201
            assert r_463.json()["employee_no"] == "00000463"

            r_464 = await client.post(
                "/api/v1/persons",
                cookies=admin_cookies,
                headers=admin_csrf,
                json={"full_name": "Auto 464 Omitted"},
            )
            assert r_464.status_code == 201
            assert r_464.json()["employee_no"] == "00000464"

            # 3) Manual 00000999 works, duplicate rejected, next auto -> 00001000
            r_999 = await client.post(
                "/api/v1/persons",
                cookies=admin_cookies,
                headers=admin_csrf,
                json={"employee_no": "00000999", "full_name": "Manual 999"},
            )
            assert r_999.status_code == 201
            assert r_999.json()["employee_no"] == "00000999"

            r_dup = await client.post(
                "/api/v1/persons",
                cookies=admin_cookies,
                headers=admin_csrf,
                json={"employee_no": "00000999", "full_name": "Dup 999"},
            )
            assert r_dup.status_code == 400

            r_1000 = await client.post(
                "/api/v1/persons",
                cookies=admin_cookies,
                headers=admin_csrf,
                json={"employee_no": "", "full_name": "Auto 1000"},
            )
            assert r_1000.status_code == 201
            assert r_1000.json()["employee_no"] == "00001000"

            # 4) /persons/new HTML page has NO required attr on #employee_no and shows next suggestion
            r_page = await client.get("/persons/new", cookies=admin_cookies)
            assert r_page.status_code == 200
            html = r_page.text
            inp_match = re.search(r'<input[^>]*id="employee_no"[^>]*>', html)
            assert inp_match is not None, "#employee_no input not found in /persons/new"
            assert "required" not in inp_match.group(0).lower()
            assert "00001001" in html
            assert "/api/v1/persons/next-employee-no" in html
            assert "Điền mã này" in html
            assert "Mã nhân viên là bắt buộc" not in html
    finally:
        app.dependency_overrides.pop(get_db, None)
        await _clear_persons(db)
        await db.execute(delete(User).where(User.id.in_([admin.id, viewer.id])))
        await db.commit()

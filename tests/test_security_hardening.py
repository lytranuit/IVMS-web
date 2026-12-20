"""OWASP Security Hardening & Secret Leak Regression Suite."""

import io
import re
import subprocess
import uuid
import zipfile
from pathlib import Path

import httpx
import pytest
from sqlalchemy import delete, text

from app.core.config import settings
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    decrypt_secret,
    detect_image_extension,
    encrypt_secret,
    hash_password,
    is_encrypted_secret,
    login_rate_limiter,
)
from app.main import _migrate_plaintext_secrets, app
from app.models.access_event import AccessEvent
from app.models.api_key import ApiKey
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.person import Person, PersonFingerprint
from app.models.third_party_db import ThirdPartyDbConfig
from app.models.user import User
from app.services import api_key_service, backup_service, device_service, person_service, sql_server_service

pytestmark = pytest.mark.asyncio

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Split patterns via chr/concat so the test file itself never triggers a false positive
FORBIDDEN_LEAK_REGEX = re.compile(
    "|".join([
        "Quil" + "ong",
        "123456" + "7a",
        "login" + "12",
        r"192\.168\." + r"40\.",
        r"192\.168\." + r"60\.",
        r"192\.168\." + r"99\.",
        "NHAN" + "SU",
        "web" + "service",
        "a_" + "hik",
        r"tran\." + "dl",
        "asta" + "healthcare",
        "ENAD" + "3014",
        "ENGK" + "527",
        "FB54" + "65",
        "FD72" + "85",
    ]),
    re.IGNORECASE,
)


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _make_user(db, role: str = "ADMIN", password: str = "SecPass!234") -> User:
    u = User(
        username=f"sec_{role.lower()}_{_uid()}",
        password_hash=hash_password(password),
        role=role,
        is_active=True,
    )
    db.add(u)
    await db.flush()
    return u


async def test_zero_hardcoded_secrets_in_git_tracked_files():
    """Ensure NO git-tracked file contains factory passwords, internal IPs, serials, or DB names."""
    res = subprocess.run(
        ["git", "ls-files"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    tracked_files = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    assert len(tracked_files) > 0

    leaks: list[str] = []
    for rel in tracked_files:
        p = PROJECT_ROOT / rel
        if not p.is_file():
            continue
        # Ensure sensitive local files are never tracked by git
        assert rel != ".env", ".env must never be tracked by Git!"
        assert not rel.endswith(".local.json"), f"Local seed {rel} must never be tracked!"
        assert not rel.endswith(".db"), f"SQLite DB {rel} must never be tracked!"
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        m = FORBIDDEN_LEAK_REGEX.search(content)
        if m:
            leaks.append(f"{rel}: matched {m.group(0)!r}")

    assert leaks == [], f"Sensitive values found in tracked files: {leaks}"


async def test_encryption_at_rest_and_transparent_migration(db):
    """Device & SQL Server passwords are encrypted with Fernet (`enc:...`), never exposed in APIs."""
    plain = "SuperSecretDevicePw!99"
    enc = encrypt_secret(plain)
    assert is_encrypted_secret(enc)
    assert plain not in enc
    assert decrypt_secret(enc) == plain
    # Re-encrypting an already-encrypted token is idempotent
    assert encrypt_secret(enc) == enc

    host = f"10.77.1.{uuid.uuid4().int % 200 + 10}"
    dev = await device_service.create_device(db, {
        "name": f"EncDev_{_uid()}",
        "host": host,
        "port": 80,
        "username": "admin",
        "password": plain,
    })
    assert is_encrypted_secret(dev.password)
    assert plain not in dev.password
    # Adapter transparently decrypts when connecting
    adapter = device_service.adapter_for_device(dev)
    assert adapter._device_password == plain
    # Serializer never exposes password
    ser = device_service.serialize_device(dev)
    assert "password" not in ser
    assert ser["has_password"] is True

    # Simulate legacy plaintext row in SQLite and run startup migration
    await db.execute(
        text("UPDATE devices SET password = :p WHERE id = :id"),
        {"p": "LegacyPlaintext123", "id": dev.id},
    )
    await db.flush()
    conn = await db.connection()
    await conn.run_sync(_migrate_plaintext_secrets)
    await db.refresh(dev)
    assert is_encrypted_secret(dev.password)
    assert decrypt_secret(dev.password) == "LegacyPlaintext123"

    # Fingerprint serializer never leaks raw template_data
    p = await person_service.create_person(db, {"employee_no": f"FP_{_uid()}", "full_name": "FP Sec Test"})
    fp = PersonFingerprint(
        person_id=p.id,
        finger_no=1,
        finger_type="normalFP",
        template_data="RAW_BIOMETRIC_TEMPLATE_SECRET_DATA",
    )
    db.add(fp)
    await db.flush()
    fp_dict = person_service.fingerprint_to_dict(fp)
    assert "template_data" not in fp_dict
    assert fp_dict["has_template"] is True

    await db.delete(fp)
    await person_service.delete_person(db, p.id)
    await device_service.delete_device(db, dev.id)
    await db.flush()


async def test_webhook_blocks_unknown_ip_and_allows_device_or_secret(db, monkeypatch):
    """POST /api/v1/events/hikvision-push rejects unknown IPs with 403, allows active Device IP or X-Webhook-Token."""
    monkeypatch.setattr(settings, "webhook_allowed_device_ips_only", True)
    monkeypatch.setattr(settings, "webhook_secret", "whsec-test-token-456")

    reg_ip = f"10.55.1.{uuid.uuid4().int % 200 + 10}"
    dev = Device(
        name=f"WhDev_{_uid()}",
        host=reg_ip,
        port=80,
        username="admin",
        password=encrypt_secret("pw"),
        is_active=True,
    )
    db.add(dev)
    await db.flush()

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        # 1. Unknown external IP without secret -> 403 Forbidden
        transport_bad = httpx.ASGITransport(app=app, client=("203.0.113.99", 55555))
        async with httpx.AsyncClient(transport=transport_bad, base_url="http://test") as client:
            r_bad = await client.post("/api/v1/events/hikvision-push", content=b"")
            assert r_bad.status_code == 403

            # 2. Unknown IP WITH valid X-Webhook-Token -> 200 OK
            r_tok = await client.post(
                "/api/v1/events/hikvision-push",
                headers={"X-Webhook-Token": "whsec-test-token-456"},
                content=b"",
            )
            assert r_tok.status_code == 200

            # 3. Unknown IP WITH wrong X-Webhook-Token -> 403 Forbidden
            r_wrong = await client.post(
                "/api/v1/events/hikvision-push",
                headers={"X-Webhook-Token": "wrong-secret"},
                content=b"",
            )
            assert r_wrong.status_code == 403

        # 4. Registered active Device.host IP -> 200 OK
        transport_good = httpx.ASGITransport(app=app, client=(reg_ip, 55555))
        async with httpx.AsyncClient(transport=transport_good, base_url="http://test") as client:
            r_dev = await client.post("/api/v1/events/hikvision-push", content=b"")
            assert r_dev.status_code == 200
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
        await db.delete(dev)
        await db.commit()


async def test_backup_path_traversal_and_zip_slip_blocked(tmp_path):
    """Backup filename validator and Zip extractor must block path traversal and Zip Slip."""
    for evil in ("../.env", "..\\hikaccess.db", "/etc/passwd.zip", "a/b.zip", "notes.txt", ""):
        with pytest.raises(ValueError):
            backup_service.validate_backup_filename(evil)
        with pytest.raises(ValueError):
            backup_service.get_backup_file_path(evil, backups_dir=tmp_path)

    # Craft malicious Zip Slip archive
    evil_zip = tmp_path / "evil_slip.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../pwned.txt", "malicious")
        zf.writestr("hikaccess.db", "not-a-db")

    extract_dir = tmp_path / "extract"
    extract_dir.mkdir()
    with pytest.raises(ValueError, match="Zip Slip"):
        backup_service._extract_and_validate_sync(evil_zip, extract_dir)


async def test_face_upload_validates_magic_bytes_and_uses_uuid_filename(db):
    """Face uploads reject spoofed extensions and save validated images under random UUID names."""
    assert detect_image_extension(b"<script>alert(1)</script>") is None
    assert detect_image_extension(b"\xff\xd8\xff\xe0" + b"\x00" * 16) == ".jpg"
    assert detect_image_extension(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16) == ".png"
    assert detect_image_extension(b"RIFF\x00\x00\x00\x00WEBP" + b"\x00" * 8) == ".webp"

    admin = await _make_user(db, "ADMIN")
    person = await person_service.create_person(db, {"employee_no": f"IMG_{_uid()}", "full_name": "Image Test"})
    token = create_access_token({"sub": admin.username})
    csrf = "csrf-face-upload-test"

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    uploaded_file: Path | None = None
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            client.cookies.set("access_token", token)
            client.cookies.set("csrf_token", csrf)

            # Fake JPEG (HTML/XSS payload renamed to .jpg) -> 400 rejected
            r_fake = await client.post(
                f"/api/v1/persons/{person.id}/face",
                headers={"X-CSRF-Token": csrf},
                files={"file": ("evil.jpg", io.BytesIO(b"<html><script>alert(1)</script></html>"), "image/jpeg")},
            )
            assert r_fake.status_code == 400

            # Real PNG magic bytes -> 200 OK with UUID filename (never client filename)
            valid_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
            r_ok = await client.post(
                f"/api/v1/persons/{person.id}/face",
                headers={"X-CSRF-Token": csrf},
                files={"file": ("../../client_name.png", io.BytesIO(valid_png), "image/png")},
            )
            assert r_ok.status_code == 200
            rel_path = r_ok.json()["face_image_path"]
            assert rel_path.startswith("uploads/faces/face_")
            assert rel_path.endswith(".png")
            assert "client_name" not in rel_path
            uploaded_file = PROJECT_ROOT / "app" / "static" / rel_path
            assert uploaded_file.is_file()
    finally:
        app.dependency_overrides.pop(get_db, None)
        if uploaded_file and uploaded_file.is_file():
            uploaded_file.unlink(missing_ok=True)
        await db.execute(delete(AuditLog).where(AuditLog.actor == admin.username))
        await person_service.delete_person(db, person.id)
        await db.delete(admin)
        await db.commit()


async def test_login_rate_limit_security_headers_csrf_and_api_key(db, monkeypatch):
    """Verify login rate limiting (429), security headers, CSRF enforcement, and X-API-Key exemption."""
    login_rate_limiter.reset()
    monkeypatch.setattr(settings, "login_rate_limit_max_attempts", 3)
    monkeypatch.setattr(settings, "login_rate_limit_window_seconds", 60)

    admin = await _make_user(db, "ADMIN", password="CorrectPassword!1")
    key_obj, raw_api_key = await api_key_service.create_api_key(db, f"SecKey_{_uid()}", "ADMIN")

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        # 1. Security headers + login brute-force rate limit on /api/v1/auth/login
        transport_ip1 = httpx.ASGITransport(app=app, client=("198.51.100.11", 40001))
        async with httpx.AsyncClient(transport=transport_ip1, base_url="http://test") as client:
            for _ in range(3):
                r_fail = await client.post(
                    "/api/v1/auth/login",
                    json={"username": admin.username, "password": "wrong-password"},
                )
                assert r_fail.status_code == 401
                assert r_fail.headers.get("X-Content-Type-Options") == "nosniff"
                assert r_fail.headers.get("X-Frame-Options") == "SAMEORIGIN"
                assert r_fail.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"

            # 4th attempt is rate-limited with 429 Too Many Requests
            r_429 = await client.post(
                "/api/v1/auth/login",
                json={"username": admin.username, "password": "CorrectPassword!1"},
            )
            assert r_429.status_code == 429
            assert r_429.headers.get("Retry-After")

        # 2. Web /login rate-limit check on a separate IP
        transport_ip2 = httpx.ASGITransport(app=app, client=("198.51.100.12", 40002))
        async with httpx.AsyncClient(transport=transport_ip2, base_url="http://test") as client:
            for _ in range(3):
                r_w = await client.post("/login", data={"username": admin.username, "password": "bad"})
                assert r_w.status_code == 401
            r_w429 = await client.post("/login", data={"username": admin.username, "password": "bad"})
            assert r_w429.status_code == 429

        # 3. CSRF enforcement on cookie auth vs stateless X-API-Key exemption
        transport_csrf = httpx.ASGITransport(app=app, client=("198.51.100.13", 40003))
        async with httpx.AsyncClient(transport=transport_csrf, base_url="http://test") as client:
            token = create_access_token({"sub": admin.username})
            csrf = "csrf-hardening-777"
            client.cookies.set("access_token", token)
            client.cookies.set("csrf_token", csrf)

            # State-changing POST without X-CSRF-Token -> 403
            r_no_csrf = await client.post("/api/v1/folders", json={"name": f"NoCsrf_{_uid()}"})
            assert r_no_csrf.status_code == 403

            # State-changing POST with valid X-CSRF-Token -> 201
            r_csrf_ok = await client.post(
                "/api/v1/folders",
                headers={"X-CSRF-Token": csrf},
                json={"name": f"WithCsrf_{_uid()}"},
            )
            assert r_csrf_ok.status_code == 201
            fid1 = r_csrf_ok.json()["id"]

            # Clean up via DELETE with X-API-Key (stateless, exempt from CSRF)
            r_key = await client.delete(
                f"/api/v1/folders/{fid1}",
                headers={"X-API-Key": raw_api_key},
            )
            assert r_key.status_code == 200

            # 4. Loading overlay regression check on /api-integration & base.html
            r_int = await client.get("/api-integration")
            assert r_int.status_code == 200
            html = r_int.text
            assert "document.querySelectorAll('#sidebar a[href]')" in html
            assert "document.querySelectorAll('.nav-link')" not in html
            assert "shown.bs.tab" in html
            assert "hashchange" in html
            assert "Escape" in html
            assert 'data-bs-toggle="tab"' in html
    finally:
        login_rate_limiter.reset()
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AuditLog).where(AuditLog.actor.in_([admin.username, f"apikey:{key_obj.name}"])))
        await db.execute(delete(ApiKey).where(ApiKey.id == key_obj.id))
        await db.delete(admin)
        await db.commit()

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.csrf import csrf_middleware
from app.core.database import get_db
from app.core.security import create_access_token, hash_password, verify_password
from app.dashboard import router
from app.models.base import Base
from app.models.user import User
from app.services.auth_service import bootstrap_admin


@pytest.mark.parametrize("length", [10, 128])
async def test_password_change(tmp_path, monkeypatch, length):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path.as_posix()}/test.db")
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    old = "old-pass" if length == 10 else "old test passphrase"
    new = "TestPass9!" + "x" * (length - 10)
    assert len(new) == length
    async with sessions.begin() as db:
        for name, role in [("admin", "ADMIN"), ("viewer", "VIEWER")]:
            db.add(User(username=name, role=role, password_hash=hash_password(old)))

    async def isolated_db():
        async with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(router)
    app.middleware("http")(csrf_middleware)
    app.dependency_overrides[get_db] = isolated_db
    path = "/account/password"
    data = dict(current_password=old, new_password=new, confirm_password=new, username="viewer")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test.local") as client:
        async def login(name, password):
            return (await client.post("/login", data=dict(username=name, password=password))).status_code

        await client.get("/login")
        headers = {"X-CSRF-Token": client.cookies["csrf_token"]}
        assert (await client.post(path, headers=headers, data=data)).status_code == 401
        assert await login("viewer", old) == 303
        assert (await client.get(path)).status_code == 403
        assert (await client.post(path, headers=headers, data=data)).status_code == 403
        assert await login("admin", old) == 303
        token = client.cookies["access_token"]
        page = await client.get(path)
        assert page.status_code == 200 and page.text.count('type="password"') == 3
        for extra in [{}, {"X-CSRF-Token": "bad"}, {"Authorization": "Bearer invalid"}, {"X-API-Key": "invalid"}]:
            assert (await client.post(path, headers=extra, data=data)).status_code == 403
        for invalid in [
            dict(current_password="wrong"), dict(confirm_password="different"),
            dict(new_password="a" * 9, confirm_password="a" * 9),
            dict(new_password="b" * 129, confirm_password="b" * 129),
            dict(new_password=old, confirm_password=old),
        ]:
            response = await client.post(path, headers=headers, data=data | invalid)
            assert response.status_code == 400
            assert old not in response.text and new not in response.text
        assert (await client.post(path, headers=headers, data=data)).status_code == 204
        assert "access_token" not in client.cookies
        for stale in [token, create_access_token({"sub": "admin", "role": "ADMIN"})]:
            assert (await client.get(path, headers={"Cookie": f"access_token={stale}"})).status_code == 401
        monkeypatch.setattr("app.services.auth_service.settings.bootstrap_admin_password", old)
        async with sessions() as db:
            assert await bootstrap_admin(db) is None
            stored = (await db.get(User, 1)).password_hash
            assert stored != new and verify_password(new, stored)
        assert await login("admin", old) == 401
        assert await login("admin", new) == 303
        assert (await client.get(path)).status_code == 200
        assert await login("viewer", old) == 303
    await engine.dispose()

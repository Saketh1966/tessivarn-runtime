"""Pytest fixtures providing isolated temporary SQLite databases and FastAPI test clients."""

from pathlib import Path

import pytest
from backend.container import AppContainer
from backend.db import Base, create_engine_and_sessionmaker, get_db
from backend.main import create_app
from httpx import ASGITransport, AsyncClient


@pytest.fixture
async def isolated_env(tmp_path: Path):
    """Create isolated database, session factory, AppContainer, and FastAPI app."""
    db_file = tmp_path / "test_tessivarn.db"
    engine, session_factory = create_engine_and_sessionmaker(
        f"sqlite+aiosqlite:///{db_file.as_posix()}"
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    container = AppContainer(
        policy_dir=Path("policies"),
        model_path=Path("datasets/isolation_forest_model.joblib"),
        hmac_key="test-hmac-integrity-key",
    )
    app = create_app(container=container)

    async def override_get_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    yield {
        "app": app,
        "container": container,
        "session_factory": session_factory,
        "engine": engine,
        "tmp_path": tmp_path,
    }

    app.dependency_overrides.clear()
    await engine.dispose()


@pytest.fixture
async def client(isolated_env):
    """Async HTTPX client bound to the isolated FastAPI app."""
    transport = ASGITransport(app=isolated_env["app"])
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac

"""Shared fixtures. Every test runs against a throwaway SQLite ledger."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import pytest_asyncio

from app.audit import AuditLedger
from app.config import Settings
from app.engine import GatewayEngine
from app.main import create_app
from app.policy import PolicyEngine
from app.scanner import PromptInjectionScanner


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Offline settings: no .env, no Adaption endpoint, temp database."""
    return Settings(
        _env_file=None,
        sqlite_db_path=str(tmp_path / "audit.db"),
        rate_limit_per_min=100_000,
    )


@pytest.fixture
def policy(settings: Settings) -> PolicyEngine:
    return PolicyEngine(settings)


@pytest.fixture
def ledger(settings: Settings):
    store = AuditLedger(settings.resolve_db_path())
    try:
        yield store
    finally:
        store.close()


@pytest_asyncio.fixture
async def scanner(settings: Settings):
    instance = PromptInjectionScanner(settings)
    await instance.start()
    try:
        yield instance
    finally:
        await instance.aclose()


@pytest_asyncio.fixture
async def engine(settings: Settings, scanner: PromptInjectionScanner, ledger: AuditLedger):
    return GatewayEngine(settings, scanner, ledger)


@pytest_asyncio.fixture
async def client(settings: Settings):
    application = create_app(settings)
    async with application.router.lifespan_context(application):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://bodyguard.test") as http:
            yield http


@pytest_asyncio.fixture
async def small_quota_client(tmp_path: Path):
    """App with a 3 requests/minute quota, to exercise the limiter."""
    settings = Settings(
        _env_file=None,
        sqlite_db_path=str(tmp_path / "quota.db"),
        rate_limit_per_min=3,
    )
    application = create_app(settings)
    async with application.router.lifespan_context(application):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://bodyguard.test") as http:
            yield http

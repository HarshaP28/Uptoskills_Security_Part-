from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import pytest

TEST_DIR = Path(__file__).parent / ".tmp_test"
TEST_DIR.mkdir(parents=True, exist_ok=True)
TEST_DB = TEST_DIR / "test_security.db"
if TEST_DB.exists():
    TEST_DB.unlink()

os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB.as_posix()}"
os.environ["REDIS_ALLOW_MEMORY_FALLBACK"] = "true"
os.environ["GATEWAY_SIGNING_SECRET"] = "test-only-signing-secret-32-bytes-minimum"
os.environ["GEMINI_API_KEY"] = ""
os.environ["OPENAI_API_KEY"] = ""
os.environ["REQUIRE_HTTPS"] = "false"
os.environ.setdefault("VERIFY_EMAIL_DNS_MX", "false")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core.config import get_settings  # noqa: E402
from app.db.session import init_db, reset_engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def setup_db():
    get_settings.cache_clear()
    reset_engine()
    asyncio.run(init_db())
    yield


@pytest.fixture
def fastapi_app():
    return app

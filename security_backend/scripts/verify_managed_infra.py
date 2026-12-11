"""Managed PostgreSQL & Redis Verification CLI (SR-18)."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import inspect, text  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.redis_client import build_redis_client  # noqa: E402
from app.db.session import close_db, get_engine, init_db  # noqa: E402


async def verify_infrastructure(*, strict_prod: bool = False) -> tuple[bool, dict]:
    settings = get_settings()
    report: dict = {
        "app_env": settings.app_env,
        "strict_prod": strict_prod,
        "postgres": {"ok": False},
        "redis": {"ok": False},
    }

    # 1. PostgreSQL / SQLAlchemy verification
    t0 = time.perf_counter()
    try:
        await init_db()
        engine = get_engine()
        dialect = engine.dialect.name
        async with engine.connect() as conn:
            val = (await conn.execute(text("SELECT 1"))).scalar()
            tables = await conn.run_sync(lambda sync_c: inspect(sync_c).get_table_names())
        pg_ok = val == 1 and (not strict_prod or dialect == "postgresql")
        report["postgres"] = {
            "ok": pg_ok,
            "dialect": dialect,
            "ssl_mode": settings.postgres_ssl_mode,
            "table_count": len(tables),
            "tables": sorted(tables),
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
    except Exception as exc:  # noqa: BLE001
        report["postgres"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # 2. Redis verification (PING + SET/GET/DEL roundtrip)
    t1 = time.perf_counter()
    client = None
    try:
        client = build_redis_client()
        pong = await client.ping()
        probe = f"uts:infra:probe:{uuid.uuid4().hex}"
        await client.set(probe, "verified", ex=15)
        got = await client.get(probe)
        await client.delete(probe)
        info = await client.info(section="memory")
        report["redis"] = {
            "ok": bool(pong and got == "verified"),
            "tls": settings.redis_url.lower().startswith("rediss://"),
            "maxmemory_policy": info.get("maxmemory_policy", "unknown"),
            "latency_ms": round((time.perf_counter() - t1) * 1000, 2),
        }
    except Exception as exc:  # noqa: BLE001
        allowed_mem = (not strict_prod) and settings.redis_allow_memory_fallback
        report["redis"] = {
            "ok": allowed_mem,
            "mode": "memory_fallback" if allowed_mem else "down",
            "error": type(exc).__name__,
        }
    finally:
        if client is not None:
            await client.aclose()
        await close_db()

    all_ok = bool(report["postgres"].get("ok")) and bool(report["redis"].get("ok"))
    return all_ok, report


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify PostgreSQL and Redis connectivity and readiness.")
    parser.add_argument("--strict-prod", action="store_true", help="Require real PostgreSQL & Redis (no SQLite/memory).")
    args = parser.parse_args()

    ok, report = asyncio.run(verify_infrastructure(strict_prod=args.strict_prod))
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

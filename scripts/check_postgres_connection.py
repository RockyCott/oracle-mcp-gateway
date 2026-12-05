#!/usr/bin/env python3
"""Check the application database and its migration revision without printing the URL."""

from __future__ import annotations

import argparse
import asyncio
import sys

from sqlalchemy import text

from oracle_mcp.config import get_settings
from oracle_mcp.infrastructure.postgres.database import create_engine


async def run() -> tuple[str, str]:
    engine = create_engine(get_settings())
    try:
        async with engine.connect() as connection:
            version = (await connection.execute(text("SHOW server_version"))).scalar_one()
            revision = (
                await connection.execute(text("SELECT version_num FROM alembic_version"))
            ).scalar_one()
            return str(version), str(revision)
    finally:
        await engine.dispose()


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        version, revision = asyncio.run(run())
    except Exception as exc:
        print(f"PostgreSQL check failed: {type(exc).__name__}", file=sys.stderr)
        return 2
    print(f"PostgreSQL {version}; migration {revision}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

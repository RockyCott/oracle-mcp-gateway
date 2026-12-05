#!/usr/bin/env python3
"""Expire stale approvals and delete sessions, tokens and links that cannot authorize anything."""

from __future__ import annotations

import argparse
import asyncio

from oracle_mcp.application.maintenance import cleanup_expired
from oracle_mcp.config import get_settings
from oracle_mcp.container import build_container


async def run(purge_audit: bool) -> dict[str, int]:
    settings = get_settings()
    container = build_container(settings)
    try:
        await container.changes.expire_stale()
        report = await cleanup_expired(settings, container.sessions, purge_audit=purge_audit)
        return report.removed
    finally:
        await container.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--purge-audit",
        action="store_true",
        help="also delete audit events older than ORACLE_MCP_AUDIT_RETENTION_DAYS",
    )
    arguments = parser.parse_args()
    for name, count in asyncio.run(run(arguments.purge_audit)).items():
        print(f"{name}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

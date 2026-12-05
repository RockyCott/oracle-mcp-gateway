#!/usr/bin/env python3
"""Re-encrypt stored secrets with the first configured key.

Configure the keys as "new:...,old:..." and restart the service before running this.
Remove the old key only after a successful run and a verified backup.
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from oracle_mcp.application.maintenance import rotate_encryption
from oracle_mcp.config import get_settings
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.infrastructure.encryption import CredentialCipher
from oracle_mcp.infrastructure.postgres.database import create_engine, create_session_factory


async def run(dry_run: bool) -> dict[str, int]:
    settings = get_settings()
    cipher = CredentialCipher(settings.resolve_secret("encryption_keys"))
    engine = create_engine(settings)
    try:
        return await rotate_encryption(create_session_factory(engine), cipher, dry_run=dry_run)
    finally:
        await engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--dry-run", action="store_true", help="count and verify, change nothing")
    arguments = parser.parse_args()
    try:
        counts = asyncio.run(run(arguments.dry_run))
    except OracleMCPError as exc:
        print(f"Rotation aborted, nothing changed: {exc.code}", file=sys.stderr)
        return 2
    for name, count in counts.items():
        print(f"{name}: {count}")
    print("Dry run: nothing changed." if arguments.dry_run else "Rotation completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

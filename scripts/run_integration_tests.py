#!/usr/bin/env python3
"""Run the PostgreSQL integration tests against a disposable container."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time

NAME = "oracle-mcp-integration-postgres"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=55433)
    parser.add_argument("pytest_args", nargs="*", help="extra pytest arguments")
    arguments = parser.parse_args()
    docker = shutil.which("docker")
    if docker is None:
        print("Docker is required.", file=sys.stderr)
        return 2

    def run(*command: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([docker, *command], check=check, capture_output=True)  # noqa: S603

    run("rm", "-f", NAME, check=False)
    run(
        "run", "-d", "--name", NAME, "-p", f"127.0.0.1:{arguments.port}:5432",
        "-e", "POSTGRES_USER=test", "-e", "POSTGRES_PASSWORD=test", "-e", "POSTGRES_DB=test",
        "--tmpfs", "/var/lib/postgresql/data", "postgres:17.7-bookworm",
    )  # fmt: skip
    try:
        for _ in range(60):
            probe = run(
                "exec", NAME, "psql", "-h", "127.0.0.1", "-U", "test", "-c", "SELECT 1", check=False
            )
            if probe.returncode == 0:
                break
            time.sleep(1)
        environment = {
            **os.environ,
            "ORACLE_MCP_TEST_DATABASE_URL": (
                f"postgresql+asyncpg://test:test@127.0.0.1:{arguments.port}/test"
            ),
        }
        return subprocess.run(  # noqa: S603
            [sys.executable, "-m", "pytest", "tests/integration", *arguments.pytest_args],
            env=environment,
            check=False,
        ).returncode
    finally:
        run("rm", "-f", NAME, check=False)


if __name__ == "__main__":
    raise SystemExit(main())

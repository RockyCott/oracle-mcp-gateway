#!/usr/bin/env python3
"""Run the acceptance scenarios on disposable synthetic infrastructure.

Requires infra/keycloak to be running. Uses only the synthetic Oracle targets from the test stack.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--keep", action="store_true", help="leave the environment running")
    parser.add_argument(
        "--no-build", action="store_true", help="reuse the oracle-mcp-gateway:local image"
    )
    arguments = parser.parse_args()
    docker = shutil.which("docker")
    if docker is None:
        print("Docker is required.", file=sys.stderr)
        return 2
    environment = {
        **os.environ,
        "ORACLE_MCP_E2E": "1",
        "E2E_ENCRYPTION_KEYS": f"e2e:{Fernet.generate_key().decode('ascii')}",
    }
    compose = [
        docker, "compose", "--env-file", str(ROOT / "infra/keycloak/.env"),
        "-f", str(ROOT / "infra/testing/compose.yaml"),
    ]  # fmt: skip

    def run(*command: str) -> int:
        return subprocess.run(command, env=environment, cwd=ROOT, check=False).returncode  # noqa: S603

    if not arguments.no_build and run(docker, "build", "--tag", "oracle-mcp-gateway:local", "."):
        return 2
    run(*compose, "down", "--volumes", "--timeout", "5")
    try:
        if run(*compose, "up", "--detach", "--wait", "--wait-timeout", "300"):
            run(*compose, "logs", "--tail", "40")
            return 2
        return run(sys.executable, "-m", "pytest", "tests/e2e", "--no-cov", "-v")
    finally:
        if not arguments.keep:
            run(*compose, "down", "--volumes", "--timeout", "5")


if __name__ == "__main__":
    raise SystemExit(main())

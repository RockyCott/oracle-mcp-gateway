#!/usr/bin/env python3
"""Print new random key material. Redirect the output to a protected file."""

from __future__ import annotations

import argparse
import secrets
from datetime import UTC, datetime

from cryptography.fernet import Fernet


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("encryption", "session", "metrics"))
    parser.add_argument(
        "--key-id", default=datetime.now(UTC).strftime("k%Y%m%d"), help="encryption key identifier"
    )
    arguments = parser.parse_args()
    if arguments.kind == "encryption":
        if not arguments.key_id.replace("-", "").isalnum():
            parser.error("--key-id accepts letters, digits and hyphens")
        print(f"{arguments.key_id}:{Fernet.generate_key().decode('ascii')}")
    else:
        print(secrets.token_urlsafe(48))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

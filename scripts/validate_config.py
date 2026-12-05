#!/usr/bin/env python3
"""Validate settings and the connection registry without connecting to any service."""

from __future__ import annotations

import argparse

from oracle_mcp.config.check import main as validate

if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    raise SystemExit(validate())

#!/usr/bin/env python3
"""Smoke client: OAuth discovery, Authorization Code + PKCE and MCP tool calls.

Passwords are never arguments: login happens in the browser.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from fastmcp import Client
from fastmcp.client.auth import OAuth
from key_value.aio.stores.filetree import (
    FileTreeStore,
    FileTreeV1CollectionSanitizationStrategy,
    FileTreeV1KeySanitizationStrategy,
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    result.add_argument("--url", default="http://localhost:8010/mcp")
    result.add_argument("--issuer", default="http://localhost:8080/realms/oracle-mcp")
    result.add_argument("--client-id", default="oracle-mcp", help="static public client (Keycloak)")
    auth = result.add_mutually_exclusive_group()
    auth.add_argument(
        "--dynamic-registration",
        action="store_true",
        help="register the client dynamically; required when Oracle is the identity provider",
    )
    auth.add_argument(
        "--bearer", action="store_true", help="use the token in ORACLE_MCP_ACCESS_TOKEN"
    )
    commands = result.add_subparsers(dest="command", required=True)

    def command(name: str, help_text: str, *names: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=help_text)
        for item in names:
            sub.add_argument(f"--{item}", required=True)
        return sub

    command("login", "authenticate and initialize the MCP session")
    command("logout", "delete the local session")
    command("tools", "list tools")
    command("identity", "show the authenticated identity")
    command("connections", "list connections visible to the identity")
    command("accounts", "show the linked Oracle accounts")
    command("link", "request a protected account-link URL", "connection")
    command("link-status", "check an account-link challenge", "challenge")
    command("schemas", "list schemas", "connection")
    tables = command("tables", "list tables", "connection")
    tables.add_argument("--schema")
    command("describe", "describe a table", "connection", "schema", "table")
    command("validate", "validate a SELECT without running it", "connection", "sql")
    query = command("query", "run a read-only query", "connection", "sql")
    query.add_argument("--binds", default="{}", help="JSON object; never include credentials")
    query.add_argument(
        "--credential-mode", default="auto", choices=("auto", "personal", "shared_readonly")
    )
    compare = command(
        "compare", "compare two schemas", "source", "target", "source-schema", "target-schema"
    )
    compare.add_argument("--tables", help="comma-separated tables for a detailed comparison")
    compare.add_argument("--proposal", action="store_true", help="add a non-executed SQL proposal")
    prepare = command("prepare", "prepare a change", "connection", "sql", "justification")
    prepare.add_argument("--binds", default="{}")
    for name, help_text in (
        ("request", "submit a prepared change for approval"),
        ("status", "show a change request"),
        ("execute", "execute an approved change once"),
        ("cancel", "cancel a change request"),
    ):
        command(name, help_text, "id")
    command("requests", "list own change requests")
    return result


def state_directory() -> Path:
    configured = os.environ.get("ORACLE_MCP_CLIENT_STATE_DIR")
    return (
        Path(configured).expanduser()
        if configured
        else Path.home() / ".config/oracle-mcp-gateway/client"
    )


def oauth(args: argparse.Namespace, state: Path) -> OAuth:
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(state, 0o700)
    # Token files inherit a private mode even where the store would be more permissive.
    os.umask(0o077)
    store = FileTreeStore(
        data_directory=state,
        key_sanitization_strategy=FileTreeV1KeySanitizationStrategy(state),
        collection_sanitization_strategy=FileTreeV1CollectionSanitizationStrategy(state),
    )
    static = (
        {} if args.dynamic_registration else {"client_id": args.client_id, "issuer": args.issuer}
    )
    return OAuth(args.url, token_storage=store, callback_host="127.0.0.1", **static)


def binds(value: str) -> dict[str, Any]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"--binds is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SystemExit("--binds must be a JSON object")
    return parsed


def request_for(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    simple: dict[str, tuple[str, dict[str, Any]]] = {
        "identity": ("get_current_identity", {}),
        "connections": ("list_connections", {}),
        "accounts": ("list_my_accounts", {}),
        "requests": ("list_my_requests", {}),
    }
    if args.command in simple:
        return simple[args.command]
    if args.command in {"request", "status", "execute", "cancel"}:
        tool = {
            "request": "request_approval",
            "status": "get_change_request",
            "execute": "execute_approved_change",
            "cancel": "cancel_change_request",
        }[args.command]
        return tool, {"request_id": args.id}
    if args.command == "link-status":
        return "get_account_link_status", {"challenge_id": args.challenge}
    if args.command == "compare":
        base = {
            "source_connection_id": args.source,
            "target_connection_id": args.target,
            "source_schema": args.source_schema,
            "target_schema": args.target_schema,
        }
        if not args.tables:
            return "compare_schemas", base
        tables = [item.strip() for item in args.tables.split(",") if item.strip()]
        tool = "generate_schema_diff" if args.proposal else "compare_tables"
        return tool, {**base, "tables": tables}
    target: dict[str, Any] = {"connection_id": args.connection}
    if args.command == "link":
        return "request_account_link", target
    if args.command == "schemas":
        return "list_schemas", target
    if args.command == "tables":
        return "list_tables", {**target, **({"schema": args.schema} if args.schema else {})}
    if args.command == "describe":
        return "describe_table", {**target, "schema": args.schema, "table": args.table}
    if args.command == "validate":
        return "validate_query", {**target, "sql": args.sql}
    if args.command == "query":
        return "execute_query", {
            **target,
            "sql": args.sql,
            "binds": binds(args.binds),
            "credential_mode": args.credential_mode,
        }
    return "prepare_change", {
        **target,
        "sql": args.sql,
        "binds": binds(args.binds),
        "justification": args.justification,
    }


async def call(args: argparse.Namespace) -> int:
    state = state_directory()
    if args.command == "logout":
        if state.exists():
            shutil.rmtree(state)
        print("Local session deleted. Revoke it in the portal or the identity provider too.")
        return 0
    authentication: str | OAuth
    if args.bearer:
        token = os.environ.get("ORACLE_MCP_ACCESS_TOKEN")
        if not token:
            print("Set ORACLE_MCP_ACCESS_TOKEN before using --bearer.", file=sys.stderr)
            return 2
        authentication = token
    else:
        authentication = oauth(args, state)
    async with Client(args.url, auth=authentication, timeout=60) as client:
        if args.command in {"login", "tools"}:
            tools = await client.list_tools()
            if args.command == "login":
                print(f"Authenticated; {len(tools)} tools are available.")
            else:
                for tool in tools:
                    print(f"{tool.name}: {(tool.description or '').strip().splitlines()[0]}")
            return 0
        name, arguments = request_for(args)
        result = await client.call_tool(name, arguments, raise_on_error=False)
    if result.structured_content is None:
        for block in result.content:
            print(getattr(block, "text", block), file=sys.stderr)
        return 1
    print(json.dumps(result.structured_content, ensure_ascii=False, indent=2, default=str))
    return 0 if result.structured_content.get("status") == "success" else 3


def main() -> int:
    args = parser().parse_args()
    try:
        return asyncio.run(call(args))
    except (RuntimeError, OSError) as exc:
        print(f"MCP client failed: {exc}", file=sys.stderr)
        hint = (
            "Check --url and ORACLE_MCP_ACCESS_TOKEN."
            if args.bearer
            else "Check --url and --dynamic-registration. To reset the local session, log out."
        )
        print(hint, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

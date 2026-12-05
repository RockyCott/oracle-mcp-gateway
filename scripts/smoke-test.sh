#!/bin/sh
# Unauthenticated smoke test: health, readiness and OAuth resource metadata.
set -eu

base_url="${1:-${ORACLE_MCP_PUBLIC_BASE_URL:-http://localhost:8010}}"
for path in /healthz /readyz /.well-known/oauth-protected-resource/mcp; do
  curl --fail --silent --show-error "${base_url}${path}"
  echo
done

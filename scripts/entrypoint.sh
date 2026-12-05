#!/bin/sh
set -eu

# MCP sessions, Oracle pools and the local rate limiter live in process memory, so
# the service runs exactly one worker.
if [ "$#" -gt 0 ]; then
  exec "$@"
fi

set -- uvicorn oracle_mcp.main:app --host 0.0.0.0 --port 8000 --workers 1 \
  --no-server-header --no-access-log --timeout-graceful-shutdown 30
if [ -n "${ORACLE_MCP_TRUSTED_PROXY_IPS:-}" ]; then
  set -- "$@" --proxy-headers --forwarded-allow-ips "$ORACLE_MCP_TRUSTED_PROXY_IPS"
else
  set -- "$@" --no-proxy-headers
fi
exec "$@"

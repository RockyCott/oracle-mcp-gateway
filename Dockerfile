# syntax=docker/dockerfile:1.7
FROM ghcr.io/astral-sh/uv:0.12.8 AS uv

FROM python:3.12.13-slim-bookworm AS builder
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.12.13-slim-bookworm AS runtime
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN groupadd --system --gid 10001 oracle-mcp \
    && useradd --system --uid 10001 --gid oracle-mcp --home-dir /app oracle-mcp
WORKDIR /app
COPY --from=builder --chown=oracle-mcp:oracle-mcp /app/.venv /app/.venv
COPY --chown=oracle-mcp:oracle-mcp alembic.ini ./
COPY --chown=oracle-mcp:oracle-mcp migrations ./migrations
COPY --chown=oracle-mcp:oracle-mcp config ./config
COPY --chown=oracle-mcp:oracle-mcp scripts ./scripts
COPY --chown=oracle-mcp:oracle-mcp --chmod=0755 scripts/entrypoint.sh /app/entrypoint.sh
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
ENTRYPOINT ["/app/entrypoint.sh"]

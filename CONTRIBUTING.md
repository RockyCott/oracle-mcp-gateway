# Contributing

Open an issue to discuss a feature or a bug. Describe the behavior, how to
reproduce it in the synthetic environment and the expected result. Keep pull
requests focused and document configuration changes.

```bash
uv sync --all-groups --frozen
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest
uv run python scripts/run_integration_tests.py
```

Use synthetic fixtures for changes to identity, SQL, Oracle and PostgreSQL.
Add regression coverage when changing an authorization or persistence
boundary. Avoid real data, connection descriptors, passwords and tokens in
commits, issues or debug output. Follow the [security policy](SECURITY.md)
for private vulnerability reports.

See [operations](docs/operations.md#run-python-on-the-host) for running the
app from an IDE. For MCP changes, test the existing tool result and any
resource fallback with the same identity and target policy. Update
[the skills and usage guide](docs/usage.md#use-the-bundled-agent-skills)
when changing the procedures or tool contracts they reference.

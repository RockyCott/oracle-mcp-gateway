from pathlib import Path

from fastmcp import Client
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from fastmcp.skills import SkillsClientExtension

from oracle_mcp.config.settings import Settings
from oracle_mcp.container import build_container
from oracle_mcp.presentation.mcp_server import build_mcp


async def test_skills_use_registered_tools_and_fall_back_to_resource_reads(tmp_path: Path) -> None:
    container = build_container(Settings(environment="test", _env_file=None))
    try:
        server = build_mcp(container, StaticTokenVerifier({}))
        async with Client(server, extensions=[SkillsClientExtension()]) as client:
            expected = {
                "oracle-schema-exploration": {
                    "list_connections",
                    "list_schemas",
                    "compare_schemas",
                },
                "oracle-bounded-query": {"validate_query", "execute_query", "get_query_limits"},
                "oracle-change-review": {
                    "prepare_change",
                    "request_approval",
                    "get_change_request",
                },
            }
            entries = {entry.frontmatter.name: entry for entry in await client.list_skills()}
            assert set(entries) == set(expected)
            tools = {tool.name for tool in await client.list_tools()}
            for name, references in expected.items():
                skill = await client.read_skill(entries[name].uri)
                assert skill.name == name and entries[name].frontmatter.description
                assert references <= tools
                instructions = skill.files["SKILL.md"].decode()
                assert all(f"`{tool}`" in instructions for tool in references)
            target = tmp_path / skill.name
            skill.to_directory(target)
            assert (target / "references/reconciliation.md").is_file()

        async with Client(server, mode="legacy") as client:
            uri = "skill://oracle-change-review/references/reconciliation.md"
            content = await client.read_resource(uri)
            assert "get_change_request" in content[0].text
    finally:
        await container.close()

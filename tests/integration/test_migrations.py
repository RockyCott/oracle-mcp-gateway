from alembic import command
from alembic.config import Config


def test_upgrade_downgrade_upgrade_and_no_model_drift(
    migrated: None, alembic_config: Config
) -> None:
    command.downgrade(alembic_config, "base")
    command.upgrade(alembic_config, "head")
    command.check(alembic_config)


def test_upgrade_from_the_previous_release(alembic_config: Config) -> None:
    command.downgrade(alembic_config, "0003")
    command.upgrade(alembic_config, "head")

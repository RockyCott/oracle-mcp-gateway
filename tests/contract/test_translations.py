import json
import re

from oracle_mcp.presentation.web.context import ERROR_MESSAGES, NOTICES, WEB_ROOT
from oracle_mcp.presentation.web.copy import (
    COPY_FALLBACKS,
    CREDENTIAL_MODE_LABELS,
    EVENT_LABELS,
    OPERATION_LABELS,
    ROLE_LABELS,
    SCOPE_LABELS,
    SETTING_LABELS,
)


def test_every_portal_text_has_an_english_translation() -> None:
    english = json.loads((WEB_ROOT / "locales/en.json").read_text(encoding="utf-8"))
    keys = {*ERROR_MESSAGES.values(), *NOTICES.values()}
    keys.update(COPY_FALLBACKS)
    for labels in (
        CREDENTIAL_MODE_LABELS,
        EVENT_LABELS,
        OPERATION_LABELS,
        ROLE_LABELS,
        SCOPE_LABELS,
        SETTING_LABELS,
    ):
        keys.update(labels.values())
    for template in (WEB_ROOT / "templates").glob("*.html"):
        source = template.read_text(encoding="utf-8")
        for double, single in re.findall(r"""\bt\((?:"([^"]+)"|'([^']+)')(?=[,)])""", source):
            keys.add(double or single)
    assert {key for key in keys if key not in english} == set()

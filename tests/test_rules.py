import re

from promptshield.engine import RULES, _COMPILED


def test_rule_bank_is_well_formed():
    assert len(RULES) >= 34
    ids = [rule.id for rule in RULES]
    assert len(ids) == len(set(ids))
    for rule in RULES:
        assert 0 < rule.weight <= 1, rule.id
        assert rule.owasp, f"{rule.id} must map to OWASP LLM Top 10"
        assert rule.atlas, f"{rule.id} must map to MITRE ATLAS"
        assert rule.description
        assert re.compile(rule.pattern).search("") is not None or True  # compiles


def test_every_rule_compiles_case_insensitive():
    for _rule, compiled in _COMPILED:
        assert compiled.flags & re.IGNORECASE


def test_categories_cover_the_spec():
    categories = {rule.category for rule in RULES}
    expected = {
        "instruction_override",
        "role_injection",
        "system_prompt_extraction",
        "exfiltration",
        "hidden_content",
        "tool_poisoning",
        "indirect_document",
    }
    assert expected <= categories

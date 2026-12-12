import pytest

from verdelta.events import Behavior
from verdelta.rules import CATEGORIES, RuleError, RuleSet, rule_from_dict, split_endpoint

VALID = {
    "id": "VD-TEST-001",
    "name": "test-rule",
    "title": "Test",
    "category": "network",
    "severity": "low",
    "description": "d",
    "rationale": "r",
    "match": {"kinds": ["connect"], "ports": [1]},
    "examples": [{"behavior": "connect import 1.2.3.4:1", "expect": True}],
}


def test_builtin_rules_load_and_self_test():
    rules = RuleSet.load()
    assert len(rules) >= 40
    assert rules.self_test() == []


def test_every_builtin_rule_has_negative_example_and_valid_category():
    for r in RuleSet.load():
        assert any(not expect for _, expect in r.examples), f"{r.id} has no negative example"
        assert r.category in CATEGORIES
        assert r.id.startswith("VD-")


@pytest.mark.parametrize(
    "mutation, message",
    [
        ({"id": "CRED-1"}, "must look like"),
        ({"severity": "urgent"}, "severity"),
        ({"category": "misc"}, "category"),
        ({"surprise": 1}, "unknown keys"),
        ({"match": {"kinds": ["teleport"]}}, "unknown kinds"),
        ({"match": {"kinds": ["connect"], "colour": "red"}}, r"unknown \[match\] keys"),
        ({"match": {"kinds": ["exec"], "argv_regex": ["("]}}, "bad regex"),
        ({"examples": []}, "examples"),
        (
            {"examples": [{"behavior": "connect import 1.2.3.4:1", "expect": False}]},
            "expect = true",
        ),
        ({"title": ""}, "title"),
    ],
)
def test_validation_errors(mutation, message):
    data = {**VALID, **mutation}
    with pytest.raises(RuleError, match=message):
        rule_from_dict(data, "t.toml")


def test_duplicate_ids_rejected():
    r = rule_from_dict(VALID, "a.toml")
    with pytest.raises(RuleError, match="duplicate id"):
        RuleSet([r, rule_from_dict(VALID, "b.toml")])


def test_custom_rules_dir(tmp_path):
    (tmp_path / "mine.toml").write_text(
        'id = "VD-CORP-001"\nname = "internal-host"\ntitle = "Talks to corp"\n'
        'category = "network"\nseverity = "high"\ndescription = "d"\nrationale = "r"\n'
        '[match]\nkinds = ["dns"]\ntargets = ["*.corp.example"]\n'
        '[[examples]]\nbehavior = "dns import db.corp.example"\nexpect = true\n'
    )
    rules = RuleSet.load([tmp_path], builtin=False)
    assert [r.id for r in rules.match(Behavior("dns", "import", "db.corp.example"))] == [
        "VD-CORP-001"
    ]


def test_match_order_severity_then_specificity():
    rules = RuleSet.load()
    ids = [r.id for r in rules.match(Behavior("exec", "import", "/usr/bin/whoami", "whoami"))]
    assert ids[0] == "VD-RECON-002" and "VD-EXEC-001" in ids


def test_split_endpoint():
    assert split_endpoint("1.2.3.4:443") == ("1.2.3.4", 443)
    assert split_endpoint("[2001:db8::1]:53") == ("2001:db8::1", 53)
    assert split_endpoint("unix:/x") == (None, None)

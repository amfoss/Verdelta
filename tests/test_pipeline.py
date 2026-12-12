"""End-to-end: saved traces -> profiles -> diff -> findings -> rendered reports."""

import json

import pytest
from builder import demo_pair

from verdelta.analysis import diff, load_profile, scan
from verdelta.cli import main
from verdelta.events import Behavior
from verdelta.report import render_json, render_markdown, render_text
from verdelta.rules import RuleSet


@pytest.fixture(scope="module")
def rules():
    return RuleSet.load()


@pytest.fixture
def report(tmp_path, rules):
    old_dir, new_dir = demo_pair(tmp_path)
    return diff(load_profile(old_dir), load_profile(new_dir), rules)


def finding(report, rule_id):
    hits = [f for f in report.findings if f.rule.id == rule_id or
            rule_id in (r.id for r in f.rules)]  # fmt: skip
    assert hits, f"{rule_id} not found in {[f.rule.id for f in report.findings]}"
    return hits[0]


def test_identical_behavior_cancels_out(tmp_path, rules):
    old_dir, _ = demo_pair(tmp_path / "a")
    again, _ = demo_pair(tmp_path / "b")
    r = diff(load_profile(old_dir), load_profile(again), rules)
    assert r.changes == [] and r.findings == []
    assert r.unchanged > 0


def test_noise_is_removed_and_counted(report):
    behaviors = {b.target for b in report.new.stats}
    assert not any("/usr/lib/python3.12" in t for t in behaviors)
    assert not any("__pycache__" in t for t in behaviors)
    assert not any("pip-unpack" in t for t in behaviors)
    dropped = report.new.dropped
    assert dropped["runtime-read"] > 0 and dropped["bytecode-cache"] > 0
    assert dropped["verdelta-command"] == 2 * report.new.runs  # install + import launch


def test_paths_are_normalized(report):
    targets = {b.target for b in report.new.stats}
    assert "$HOME/.aws/credentials" in targets
    assert "$SITE/zzz_evil.pth" in targets
    assert "$SITE/demo_pkg/**" in targets  # install writes collapse per package
    assert not any("/run-" in t for t in targets)


def test_credential_theft_found_with_decoy_and_attribution(report):
    f = finding(report, "VD-CRED-002")
    assert f.status == "added" and f.stat.behavior.phase == "import"
    assert f.decoy is True
    assert f.stat.runs_seen == f.stat.total_runs == 3
    assert f.stat.attribution.dist == "evil-helper"
    assert f.stat.attribution.method == "import-order"
    assert f.chain == ["demo-pkg", "evil-helper"]
    assert "openat" in f.stat.evidence[0] and ".aws/credentials" in f.stat.evidence[0]


def test_network_findings(report):
    assert finding(report, "VD-NET-004").stat.behavior.target == "discord.com"
    f = finding(report, "VD-NET-002")
    assert f.stat.behavior.target == "203.0.113.7:4444"
    assert f.severity == "high"
    assert "VD-NET-001" in [r.id for r in f.rules]  # also matched, listed under 'also'


def test_process_chain_inherits_attribution(report):
    curl = finding(report, "VD-EXEC-003")
    assert curl.stat.behavior.target == "/usr/bin/curl"
    assert curl.stat.attribution.dist == "evil-helper"
    assert curl.stat.attribution.method == "process"


def test_build_dir_attribution_at_install(report):
    uname = finding(report, "VD-RECON-002")
    assert uname.stat.behavior.phase == "install"
    a = uname.stat.attribution
    assert (a.dist, a.method, a.confidence) == ("evil-helper", "build-dir", "high")


def test_pth_persistence_found(report):
    f = finding(report, "VD-PERS-004")
    assert f.stat.behavior.target == "$SITE/zzz_evil.pth"
    assert f.stat.attribution.method == "path"


def test_flaky_behavior_marked_unstable(report):
    stat = report.new.stats[Behavior("connect", "import", "198.51.100.1:443")]
    assert (stat.runs_seen, stat.total_runs, stat.stable) == (1, 3, False)


def test_findings_sorted_by_severity(report):
    from verdelta.rules import SEVERITY_RANK

    ranks = [SEVERITY_RANK[f.severity] for f in report.findings]
    assert ranks == sorted(ranks, reverse=True)
    assert report.max_severity == "critical"


def test_static_signals_from_wheels(report):
    ids = {s.id for s in report.static_signals}
    assert {"VD-STATIC-001", "VD-STATIC-003", "VD-STATIC-004"} <= ids


def test_text_report_has_all_five_parts(report):
    text = render_text(report)
    for part in ("observed", "caused by", "evidence", "assessed", "ASSESSED  CRITICAL"):
        assert part in text
    assert "DECOY credential touched" in text
    assert "via demo-pkg -> evil-helper" in text
    assert "LIMITS" in text


def test_json_report_schema(report):
    data = json.loads(render_json(report))
    assert data["schema"] == "verdelta.report/1"
    assert data["versions"] == {"old": "1.0", "new": "2.0"}
    f = data["findings"][0]
    assert set(f) >= {"rule", "observed", "attribution", "assessed", "status", "version"}
    assert f["observed"]["evidence"]
    assert data["summary"]["added_behaviors"] > 0


def test_markdown_report(report):
    md = render_markdown(report)
    assert md.startswith("# verdelta report: `demo-pkg` 1.0 → 2.0")
    assert "**Observed:**" in md and "**Assessed:**" in md


def test_scan_mode_judges_single_version(tmp_path, rules):
    _, new_dir = demo_pair(tmp_path)
    r = scan(load_profile(new_dir), rules)
    assert r.mode == "scan" and r.old is None
    assert any(f.rule.id == "VD-CRED-002" for f in r.findings)
    assert all(f.status == "present" for f in r.findings)


def test_cli_analyze_exit_codes(tmp_path, capsys):
    old_dir, new_dir = demo_pair(tmp_path)
    out_json = tmp_path / "r.json"
    code = main(["analyze", str(old_dir), str(new_dir), "--json", str(out_json),
                 "--fail-on", "high"])  # fmt: skip
    assert code == 4
    assert json.loads(out_json.read_text())["assessed"]["max_severity"] == "critical"
    assert main(["analyze", str(old_dir), str(old_dir)]) == 0
    assert main(["analyze", str(tmp_path / "nope"), str(new_dir)]) == 2
    capsys.readouterr()


def test_cli_rules_test_and_list(capsys):
    assert main(["rules", "test"]) == 0
    assert "rule examples pass" in capsys.readouterr().out
    assert main(["rules", "show", "VD-PERS-004"]) == 0
    assert ".pth" in capsys.readouterr().out

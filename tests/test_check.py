"""`verdelta check`: lock files in, one rolled-up report out, traces reused."""

import json

from builder import demo_pair

from verdelta.check import render_markdown, render_text, run_check
from verdelta.cli import main
from verdelta.lockfile import parse_requirements
from verdelta.rules import RuleSet


def test_check_reuses_traces_and_rolls_up(tmp_path):
    out = tmp_path / "out"
    demo_pair(out)  # demo-pkg-1.0 and demo-pkg-2.0 already traced
    old = parse_requirements("demo-pkg==1.0\nsix==1.16.0\n", "old.txt")
    new = parse_requirements("demo-pkg==2.0\nsix==1.16.0\nnewdep==0.1\n", "new.txt")
    cr = run_check(old, new, out, RuleSet.load(), tracer=None)

    by_name = {r.change.name: r for r in cr.results}
    assert set(by_name) == {"demo-pkg", "newdep"}  # six unchanged: not listed
    demo = by_name["demo-pkg"]
    assert demo.reused == ["1.0", "2.0"] and demo.error is None
    assert demo.report.mode == "diff" and demo.max_severity in {"high", "critical"}
    assert by_name["newdep"].error and "--analyze-only" in by_name["newdep"].error
    assert cr.max_severity == demo.max_severity

    text = render_text(cr)
    assert "demo-pkg 1.0 -> 2.0" in text and "VD-CRED-002" in text
    md = render_markdown(cr)
    assert "| `demo-pkg` | 1.0 | 2.0 |" in md and "## Not analysed" in md
    d = cr.to_dict()
    assert d["summary"] == {
        "changed_pins": 2, "traced": 1, "errors": 1, "unpinned_skipped": 0,
        "rules_loaded": len(RuleSet.load()),
    }  # fmt: skip


def test_cli_check_analyze_only_exit_codes(tmp_path, capsys):
    out = tmp_path / "out"
    demo_pair(out)
    old = tmp_path / "old.txt"
    new = tmp_path / "new.txt"
    old.write_text("demo-pkg==1.0\n")
    new.write_text("demo-pkg==2.0\n")
    report = tmp_path / "check.json"

    code = main(["check", str(old), str(new), "--analyze-only", "-o", str(out),
                 "--json", str(report), "--fail-on", "high"])  # fmt: skip
    assert code == 4  # findings reached the threshold
    data = json.loads(report.read_text())
    assert data["schema"] == "verdelta.check/1"
    assert data["packages"][0]["reused_traces"] == ["1.0", "2.0"]

    new.write_text("demo-pkg==1.0\n")  # nothing changed
    assert main(["check", str(old), str(new), "--analyze-only", "-o", str(out)]) == 0
    assert "No pinned dependency changed" in capsys.readouterr().out

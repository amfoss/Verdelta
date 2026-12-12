"""Evaluation harness on synthetic traces: one harmful update, one ordinary update."""

import json

import pytest
from builder import COMMON_INSTALL, OLD_DISTS, OLD_IMPORT, demo_pair, make_version

from verdelta.cli import main
from verdelta.evaluation import (
    ManifestError,
    confusion,
    evaluate,
    load_manifest,
    render_markdown,
    summarize,
)
from verdelta.rules import RuleSet

MANIFEST = """
[dataset]
name = "unit"
description = "synthetic"

[[pair]]
name = "demo-pkg"
old = "1.0"
new = "2.0"
label = "malicious"
source = "synthetic"

[[pair]]
name = "calm-pkg"
old = "1.0"
new = "1.1"
label = "benign"
source = "synthetic"

[[pair]]
name = "ghost"
old = "0.1"
new = "0.2"
label = "benign"
source = "never traced: must be reported as an error, not dropped"
"""


@pytest.fixture
def setup(tmp_path):
    out = tmp_path / "out"
    demo_pair(out)
    for v in ("1.0", "1.1"):  # an ordinary update: identical behavior
        make_version(
            out, "calm-pkg", v, install=COMMON_INSTALL, imports=OLD_IMPORT, dists=OLD_DISTS
        )
    manifest = tmp_path / "set.toml"
    manifest.write_text(MANIFEST)
    return out, manifest


def test_manifest_validation(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text('[[pair]]\nname="a"\nold="1"\nnew="2"\nlabel="evil"\n')
    with pytest.raises(ManifestError, match="label"):
        load_manifest(bad)
    bad.write_text('[[pair]]\nname="a"\nold="1"\nnew="2"\nlabel="benign"\ncolour="x"\n')
    with pytest.raises(ManifestError, match="unknown keys"):
        load_manifest(bad)
    bad.write_text("[dataset]\nname='empty'\n")
    with pytest.raises(ManifestError, match="no"):
        load_manifest(bad)


def test_metrics(setup):
    out, manifest = setup
    ds = load_manifest(manifest)
    results = evaluate(ds, out, RuleSet.load())
    status = {r.pair.name: r.status for r in results}
    assert status == {"demo-pkg": "ok", "calm-pkg": "ok", "ghost": "error"}

    m = confusion(results, "diff", "high")
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (1, 0, 0, 1)
    assert m["detection_rate"] == 1.0 and m["false_alarm_rate"] == 0.0

    calm = next(r for r in results if r.pair.name == "calm-pkg")
    assert calm.severity["diff"] is None and calm.added_behaviors == 0


def test_scan_baseline_false_alarm_when_old_behavior_is_suspicious(tmp_path):
    """Behavior present in BOTH versions is a false alarm for scan, silent for diff."""
    out = tmp_path / "out"
    _, new_dir = demo_pair(out)
    # an ordinary 2.0 -> 2.1 update of the already-suspicious 2.0: nothing changes
    import shutil

    shutil.copytree(new_dir, out / "demo-pkg-2.1")
    manifest = tmp_path / "m.toml"
    manifest.write_text(
        '[[pair]]\nname="demo-pkg"\nold="2.0"\nnew="2.1"\nlabel="benign"\nsource="t"\n'
    )
    (r,) = evaluate(load_manifest(manifest), out, RuleSet.load())
    assert r.severity["diff"] is None
    assert r.severity["scan"] == "critical"
    assert confusion([r], "scan", "high")["fp"] == 1
    assert confusion([r], "diff", "high")["fp"] == 0


def test_typosquat_against_reference(tmp_path):
    out = tmp_path / "out"
    old_dir, new_dir = demo_pair(out)
    shutil_target = out / "requests-2.31.0"
    import shutil

    shutil.copytree(old_dir, shutil_target)
    manifest = tmp_path / "m.toml"
    manifest.write_text(
        '[[pair]]\nname="demo-pkg"\nold_name="requests"\nold="2.31.0"\nnew="2.0"\n'
        'label="malicious"\nsource="t"\n'
    )
    (r,) = evaluate(load_manifest(manifest), out, RuleSet.load())
    assert r.status == "ok" and r.severity["diff"] == "critical"


def test_summary_and_markdown(setup):
    out, manifest = setup
    ds = load_manifest(manifest)
    results = evaluate(ds, out, RuleSet.load())
    summary = summarize(ds, results, 48)
    assert summary["completed"] == 2 and summary["errors"] == 1
    assert any(
        row["rule"] == "VD-CRED-002" and row["malicious"] == 1 for row in summary["rule_firing"]
    )
    md = render_markdown(summary)
    assert "| **diff** | **high** | 1 | 0 | 0 | 100% | 0% | 100% |" in md
    assert "**error**: `ghost`" in md


def test_cli_eval_analyze_only(setup, tmp_path, capsys):
    out, manifest = setup
    results = tmp_path / "res.json"
    report = tmp_path / "eval.md"
    code = main(["eval", str(manifest), "--analyze-only", "-o", str(out),
                 "--results", str(results), "--report", str(report)])  # fmt: skip
    assert code == 0
    data = json.loads(results.read_text())
    assert data["schema"] == "verdelta.evaluation/1" and data["dataset"]["pairs"] == 3
    assert report.read_text().startswith("# verdelta evaluation: unit")
    capsys.readouterr()


def test_synthetic_manifest_matches_generator():
    """The committed manifest must be what build.py generates (no hand edits, no drift)."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).parents[1] / "examples" / "synthetic"
    spec = importlib.util.spec_from_file_location("synthetic_build", root / "build.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # defines SPECS only; main() is not called
    ds = load_manifest(root / "manifest.toml")
    assert [p.name for p in ds.pairs] == list(mod.SPECS)
    assert {p.name: p.label for p in ds.pairs} == {k: v["label"] for k, v in mod.SPECS.items()}
    assert all(p.offline and p.find_links for p in ds.pairs)
    assert sum(p.label == "malicious" for p in ds.pairs) == 11

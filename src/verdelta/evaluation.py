"""Evaluation harness (SRS EV-01..EV-05).

Runs verdelta over a labelled set of package updates and measures how well it
separates harmful updates from ordinary ones, next to a baseline that judges the
new version alone with the same rules (EV-02):

    diff method      flag an update if a behavior *added* by the new version
                     reaches the severity threshold
    scan baseline    flag an update if *any* behavior of the new version reaches it

A manifest (TOML) lists the pairs::

    [dataset]
    name = "starter"
    description = "..."

    [[pair]]
    name = "vd-demo"            # package (new version's name)
    old = "1.0"
    new = "2.0"
    label = "malicious"         # malicious | benign
    source = "synthetic demo"   # where the label comes from (EV-05)
    find_links = ["examples/demo-packages/dist"]   # optional, relative to the manifest
    offline = true              # optional: package and deps only from find_links
    old_name = "requests"       # optional: compare a typosquat to the package it imitates

Methodology rules (see docs/evaluation.md): never tune rules on the set you report,
report every failure, and keep tracing errors out of the metrics but listed.
"""

from __future__ import annotations

import json
import time
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from verdelta.analysis import AnalysisError, diff, load_profile, scan
from verdelta.inventory import canonical_name
from verdelta.rules import SEVERITIES, SEVERITY_RANK, RuleSet

LABELS = ("malicious", "benign")
METHODS = ("diff", "scan")
_PAIR_KEYS = {
    "name", "old", "new", "label", "source", "find_links", "old_name", "notes", "offline",
}  # fmt: skip


class ManifestError(ValueError):
    pass


@dataclass
class Pair:
    name: str
    old: str
    new: str
    label: str
    source: str = ""
    find_links: list[str] = field(default_factory=list)
    old_name: str | None = None
    notes: str = ""
    offline: bool = False  # install only from find_links (no package index)

    @property
    def reference(self) -> str:
        return self.old_name or self.name

    @property
    def key(self) -> str:
        ref = f"{self.old_name}=={self.old}" if self.old_name else self.old
        return f"{self.name} {ref} -> {self.new}"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "old": self.old,
            "new": self.new,
            "old_name": self.old_name,
            "label": self.label,
            "source": self.source,
        }


@dataclass
class Dataset:
    name: str
    description: str
    pairs: list[Pair]


def load_manifest(path: Path) -> Dataset:
    path = Path(path)
    try:
        data = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ManifestError(f"{path}: {exc}") from exc
    meta = data.get("dataset", {})
    pairs = []
    seen = set()
    for i, raw in enumerate(data.get("pair", []), start=1):
        where = f"{path.name} pair #{i}"
        unknown = set(raw) - _PAIR_KEYS
        if unknown:
            raise ManifestError(f"{where}: unknown keys {sorted(unknown)}")
        for key in ("name", "old", "new", "label"):
            if not isinstance(raw.get(key), str) or not raw[key]:
                raise ManifestError(f"{where}: missing '{key}'")
        if raw["label"] not in LABELS:
            raise ManifestError(f"{where}: label must be one of {LABELS}")
        links = [str((path.parent / fl).resolve()) for fl in raw.get("find_links", [])]
        pair = Pair(
            name=raw["name"],
            old=raw["old"],
            new=raw["new"],
            label=raw["label"],
            source=raw.get("source", ""),
            find_links=links,
            old_name=raw.get("old_name"),
            notes=raw.get("notes", ""),
            offline=bool(raw.get("offline", False)),
        )
        if pair.key in seen:
            raise ManifestError(f"{where}: duplicate pair {pair.key}")
        seen.add(pair.key)
        pairs.append(pair)
    if not pairs:
        raise ManifestError(f"{path}: no [[pair]] entries")
    return Dataset(meta.get("name", path.stem), meta.get("description", ""), pairs)


# --- running -------------------------------------------------------------------


@dataclass
class PairResult:
    pair: Pair
    status: str  # ok | error
    error: str = ""
    severity: dict[str, str | None] = field(default_factory=dict)  # method -> max severity
    rules: dict[str, list[str]] = field(default_factory=dict)  # method -> rule ids fired
    added_behaviors: int = 0
    unstable_findings: int = 0
    trace_seconds: float | None = None
    analyze_seconds: float = 0.0

    def flagged(self, method: str, threshold: str) -> bool:
        sev = self.severity.get(method)
        return sev is not None and SEVERITY_RANK[sev] >= SEVERITY_RANK[threshold]

    def to_dict(self) -> dict:
        return {
            **self.pair.to_dict(),
            "status": self.status,
            "error": self.error,
            "severity": self.severity,
            "rules": self.rules,
            "added_behaviors": self.added_behaviors,
            "unstable_findings": self.unstable_findings,
            "trace_seconds": self.trace_seconds,
            "analyze_seconds": round(self.analyze_seconds, 3),
        }


def version_dir(out_dir: Path, name: str, version: str) -> Path:
    return Path(out_dir) / f"{canonical_name(name)}-{version}"


def _trace_seconds(vdir: Path) -> float | None:
    """Wall time spent tracing one version, from the recorded phase durations."""
    total = 0.0
    found = False
    vj = vdir / "version.json"
    if vj.exists():
        dl = json.loads(vj.read_text()).get("download", {}).get("result", {})
        if "duration" in dl:
            total += dl["duration"]
            found = True
    for meta in vdir.glob("run-*/meta.json"):
        for phase in json.loads(meta.read_text()).get("phases", {}).values():
            if "duration" in phase:
                total += phase["duration"]
                found = True
    return round(total, 2) if found else None


def evaluate_pair(pair: Pair, out_dir: Path, rules: RuleSet, tracer=None) -> PairResult:
    """Analyse one pair, tracing missing versions first if a tracer is given."""
    old_dir = version_dir(out_dir, pair.reference, pair.old)
    new_dir = version_dir(out_dir, pair.name, pair.new)
    try:
        for name, version, vdir in ((pair.reference, pair.old, old_dir),
                                    (pair.name, pair.new, new_dir)):  # fmt: skip
            if (vdir / "version.json").exists():
                continue
            if tracer is None:
                raise AnalysisError(f"no traces at {vdir} (run without --analyze-only in the VM)")
            tracer.opts.find_links = pair.find_links
            tracer.opts.no_index = pair.offline
            tracer.trace_version(name, version)
        start = time.monotonic()
        old, new = load_profile(old_dir), load_profile(new_dir)
        d = diff(old, new, rules, allow_rename=pair.old_name is not None)
        s = scan(new, rules)
        elapsed = time.monotonic() - start
    except Exception as exc:  # one broken sample must not stop the evaluation
        return PairResult(pair, "error", error=f"{type(exc).__name__}: {exc}")

    times = [t for t in (_trace_seconds(old_dir), _trace_seconds(new_dir)) if t is not None]
    return PairResult(
        pair,
        "ok",
        severity={"diff": d.max_severity, "scan": s.max_severity},
        rules={
            "diff": sorted({f.rule.id for f in d.findings} | {x.id for x in d.static_signals}),
            "scan": sorted({f.rule.id for f in s.findings} | {x.id for x in s.static_signals}),
        },
        added_behaviors=sum(len(c.items) for c in d.changes if c.status == "added"),
        unstable_findings=sum(1 for f in d.findings if not f.stat.stable),
        trace_seconds=round(sum(times), 2) if times else None,
        analyze_seconds=elapsed,
    )


def evaluate(dataset: Dataset, out_dir: Path, rules: RuleSet, tracer=None, log=None):
    results = []
    for i, pair in enumerate(dataset.pairs, start=1):
        if log:
            log(f"[{i}/{len(dataset.pairs)}] {pair.key} ({pair.label})")
        results.append(evaluate_pair(pair, out_dir, rules, tracer))
    return results


# --- metrics -------------------------------------------------------------------


def confusion(results: list[PairResult], method: str, threshold: str) -> dict:
    ok = [r for r in results if r.status == "ok"]
    tp = sum(1 for r in ok if r.pair.label == "malicious" and r.flagged(method, threshold))
    fn = sum(1 for r in ok if r.pair.label == "malicious" and not r.flagged(method, threshold))
    fp = sum(1 for r in ok if r.pair.label == "benign" and r.flagged(method, threshold))
    tn = sum(1 for r in ok if r.pair.label == "benign" and not r.flagged(method, threshold))

    def ratio(a: int, b: int) -> float | None:
        return round(a / b, 3) if b else None

    return {
        "method": method,
        "threshold": threshold,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "detection_rate": ratio(tp, tp + fn),  # recall on harmful updates
        "false_alarm_rate": ratio(fp, fp + tn),  # share of ordinary updates flagged
        "precision": ratio(tp, tp + fp),
    }


def rule_firing(results: list[PairResult], method: str = "diff") -> list[dict]:
    """How often each rule fired on malicious vs benign pairs -- input for rule tuning."""
    mal: Counter[str] = Counter()
    ben: Counter[str] = Counter()
    for r in results:
        if r.status != "ok":
            continue
        target = mal if r.pair.label == "malicious" else ben
        target.update(r.rules.get(method, []))
    ids = sorted(set(mal) | set(ben), key=lambda i: (-(mal[i] + ben[i]), i))
    return [{"rule": i, "malicious": mal[i], "benign": ben[i]} for i in ids]


def summarize(dataset: Dataset, results: list[PairResult], rules_loaded: int) -> dict:
    from verdelta import __version__

    ok = [r for r in results if r.status == "ok"]
    traced = [r.trace_seconds for r in ok if r.trace_seconds is not None]
    return {
        "schema": "verdelta.evaluation/1",
        "tool": {"name": "verdelta", "version": __version__},
        "dataset": {
            "name": dataset.name,
            "description": dataset.description,
            "pairs": len(dataset.pairs),
            "malicious": sum(1 for p in dataset.pairs if p.label == "malicious"),
            "benign": sum(1 for p in dataset.pairs if p.label == "benign"),
        },
        "rules_loaded": rules_loaded,
        "completed": len(ok),
        "errors": len(results) - len(ok),
        "metrics": [confusion(results, m, t) for m in METHODS for t in SEVERITIES[1:]],
        "rule_firing": rule_firing(results),
        "runtime": {
            "pairs_with_timing": len(traced),
            "mean_trace_seconds": round(sum(traced) / len(traced), 1) if traced else None,
            "max_trace_seconds": max(traced) if traced else None,
        },
        "results": [r.to_dict() for r in results],
    }


def render_markdown(summary: dict, threshold: str = "high") -> str:
    ds = summary["dataset"]
    out = [
        f"# verdelta evaluation: {ds['name']}",
        "",
        f"*verdelta {summary['tool']['version']} · {ds['pairs']} pairs "
        f"({ds['malicious']} malicious, {ds['benign']} benign) · completed {summary['completed']}"
        f" · errors {summary['errors']} · rules {summary['rules_loaded']}*",
        "",
    ]
    if ds["description"]:
        out += [ds["description"], ""]
    out += [
        "## Detection vs false alarms",
        "",
        "An update counts as *flagged* when its highest finding reaches the threshold.",
        "**diff** judges only behavior added by the new version; **scan** (baseline) judges",
        "everything the new version does.",
        "",
        "| method | threshold | detected | missed | false alarms | detection rate "
        "| false-alarm rate | precision |",
        "|---|---|---|---|---|---|---|---|",
    ]

    def pct(x):
        return "n/a" if x is None else f"{x:.0%}"

    for m in summary["metrics"]:
        bold = "**" if m["threshold"] == threshold else ""
        out.append(
            f"| {bold}{m['method']}{bold} | {bold}{m['threshold']}{bold} | {m['tp']} | {m['fn']} "
            f"| {m['fp']} | {pct(m['detection_rate'])} | {pct(m['false_alarm_rate'])} "
            f"| {pct(m['precision'])} |"
        )
    out += ["", "## Per pair", "", "| pair | label | diff | scan | added | rules (diff) |",
            "|---|---|---|---|---|---|"]  # fmt: skip
    for r in summary["results"]:
        ref = f"{r['old_name']}=={r['old']}" if r["old_name"] else r["old"]
        pair = f"`{r['name']}` {ref} → {r['new']}"
        if r["status"] != "ok":
            out.append(f"| {pair} | {r['label']} | error | error | | {r['error'][:80]} |")
            continue
        sev = r["severity"]
        out.append(
            f"| {pair} | {r['label']} | {sev['diff'] or '-'} | {sev['scan'] or '-'} "
            f"| {r['added_behaviors']} | {', '.join(r['rules']['diff']) or '-'} |"
        )
    out += ["", "## Failure cases (EV-04)", ""]
    failures = [
        r for r in summary["results"]
        if r["status"] != "ok"
        or (r["label"] == "malicious"
            and SEVERITY_RANK.get(r["severity"]["diff"] or "", -1) < SEVERITY_RANK[threshold])
        or (r["label"] == "benign"
            and SEVERITY_RANK.get(r["severity"]["diff"] or "", -1) >= SEVERITY_RANK[threshold])
    ]  # fmt: skip
    if not failures:
        out.append(f"None at threshold `{threshold}`.")
    for r in failures:
        kind = (
            "error" if r["status"] != "ok"
            else "missed" if r["label"] == "malicious" else "false alarm"
        )  # fmt: skip
        out.append(f"- **{kind}**: `{r['name']}` {r['old']} → {r['new']} — "
                   f"{r['error'] or ', '.join(r['rules']['diff']) or 'no findings'}. "
                   "*Explanation: TODO (write after inspecting the report).*")  # fmt: skip
    out += ["", "## Rule firing (diff method)", "", "| rule | malicious | benign |",
            "|---|---|---|"]  # fmt: skip
    for row in summary["rule_firing"]:
        out.append(f"| {row['rule']} | {row['malicious']} | {row['benign']} |")
    rt = summary["runtime"]
    out += [
        "",
        "## Runtime",
        "",
        f"Mean tracing time per pair: {rt['mean_trace_seconds'] or 'n/a'} s "
        f"(max {rt['max_trace_seconds'] or 'n/a'} s, {rt['pairs_with_timing']} pairs timed).",
    ]
    return "\n".join(out) + "\n"

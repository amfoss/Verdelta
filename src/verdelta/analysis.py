"""From traced runs to a report: profile -> diff -> group -> rules.

Pipeline (each step is a pure function of the files on disk, so analysis can
be re-run anywhere, e.g. on the host after tracing in the VM)::

    run-N/*.strace --parse--> Events --attribute--> Events + "caused by"
                   --normalize--> Behaviors (per run)
    runs  --stability-->  VersionProfile  (behavior seen in k of n runs)
    old, new profiles --diff--> added / removed behaviors --group--> Changes
    Changes --rules--> Findings  (+ static signals from the artifacts)
"""

from __future__ import annotations

import json
import posixpath
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from verdelta.attribution import Attribution, attribute_events, strongest
from verdelta.events import Behavior
from verdelta.inventory import Inventory, canonical_name
from verdelta.normalize import NormalizedRun, PathContext, normalize_events
from verdelta.parser import parse_trace
from verdelta.rules import SEVERITY_RANK, Rule, RuleSet
from verdelta.static import (
    ArtifactInfo,
    StaticSignal,
    compare_artifacts,
    find_artifact,
    inspect_artifact,
    single_signals,
)

MAX_EVIDENCE = 5

LIMITS = [
    "Only install and import were exercised; code that runs later (when a function is "
    "called, on a timer, or on a specific date) is not observed.",
    "Packages can detect the sandbox or the tracer and behave differently (see VD-EVADE rules).",
    "The network was blocked during install and import, so behavior that depends on a "
    "server's reply (second-stage downloads) stops at the first connection attempt.",
    "Attribution by import order is a heuristic (confidence: low); nested imports can "
    "assign an event to the wrong package.",
    "Severity is an assessment by fixed rules, not proof of malice; observed events are facts.",
]


class AnalysisError(RuntimeError):
    pass


# --- per-version profile -------------------------------------------------------


@dataclass
class BehaviorStat:
    behavior: Behavior
    runs_seen: int
    total_runs: int
    events: int
    evidence: list[str]
    attribution: Attribution

    @property
    def stable(self) -> bool:
        return self.runs_seen == self.total_runs

    def to_dict(self) -> dict:
        return {
            **self.behavior.to_dict(),
            "runs_seen": self.runs_seen,
            "total_runs": self.total_runs,
            "stable": self.stable,
            "events": self.events,
            "attribution": self.attribution.to_dict(),
            "evidence": self.evidence,
        }


@dataclass
class VersionProfile:
    name: str
    version: str
    path: Path
    runs: int
    stats: dict[Behavior, BehaviorStat]
    inventory: Inventory | None
    decoys: set[str] = field(default_factory=set)
    network_isolated: bool = True
    wheelhouse: Path | None = None
    run_info: list[dict] = field(default_factory=list)
    dropped: Counter[str] = field(default_factory=Counter)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "path": str(self.path),
            "runs": self.runs,
            "behaviors": len(self.stats),
            "stable_behaviors": sum(1 for s in self.stats.values() if s.stable),
            "network_isolated": self.network_isolated,
            "decoys": sorted(self.decoys),
            "noise_dropped": dict(self.dropped.most_common()),
            "runs_detail": self.run_info,
            "warnings": self.warnings,
        }


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise AnalysisError(f"cannot read {path}: {exc}") from exc


def _process_phase(
    trace: Path, phase: str, ctx: PathContext, inventory: Inventory | None, warnings: list[str]
) -> tuple[NormalizedRun, dict]:
    if not trace.exists():
        warnings.append(f"missing trace {trace}")
        return NormalizedRun(), {}
    parsed = parse_trace(trace.read_text(errors="replace"), initial_cwd=ctx.work)
    attrs = attribute_events(parsed.events, phase, inventory)
    return normalize_events(parsed.events, phase, ctx, attrs), parsed.stats()


def load_profile(vdir: Path) -> VersionProfile:
    """Build a VersionProfile from a directory written by ``verdelta trace``."""
    vdir = Path(vdir)
    info = _read_json(vdir / "version.json")
    warnings: list[str] = []
    run_dirs = sorted(
        (d for d in vdir.glob("run-*") if (d / "meta.json").exists()),
        key=lambda d: int(d.name.split("-")[1]),
    )
    if not run_dirs:
        raise AnalysisError(f"{vdir} contains no completed runs")

    per_run: list[NormalizedRun] = []
    run_info: list[dict] = []
    dropped: Counter[str] = Counter()
    decoys: set[str] = set()
    isolated = True
    inventory: Inventory | None = None
    for rdir in run_dirs:
        meta = _read_json(rdir / "meta.json")
        ctx = PathContext.from_dict(meta["paths"])
        inv = (
            Inventory.load(rdir / "inventory.json") if (rdir / "inventory.json").exists() else None
        )
        inventory = inventory or inv
        decoys.update(meta.get("decoys", []))
        isolated = isolated and meta.get("network_isolated", False)
        merged = NormalizedRun()
        parse_stats = {}
        for phase in ("install", "import"):
            pinfo = meta.get("phases", {}).get(phase)
            if not pinfo:
                continue
            if pinfo.get("timed_out"):
                warnings.append(f"{rdir.name}: {phase} phase timed out")
            elif pinfo.get("returncode") not in (0, None):
                warnings.append(f"{rdir.name}: {phase} phase exited with {pinfo.get('returncode')}")
            nr, stats = _process_phase(rdir / pinfo["trace"], phase, ctx, inv, warnings)
            merged.merge(nr)
            parse_stats[phase] = stats
        failed_imports = {m: r for m, r in meta.get("import_results", {}).items() if r != "ok"}
        for mod, err in failed_imports.items():
            warnings.append(f"{rdir.name}: import {mod} failed: {err}")
        per_run.append(merged)
        dropped.update(merged.dropped)
        run_info.append(
            {"run": meta.get("run"), "parse": parse_stats, "failed_imports": failed_imports}
        )

    total = len(per_run)
    seen: dict[Behavior, list[int]] = {}
    for i, nr in enumerate(per_run):
        for b in nr.behaviors:
            seen.setdefault(b, []).append(i)

    stats: dict[Behavior, BehaviorStat] = {}
    for b, idxs in seen.items():
        pairs = [p for i in idxs for p in per_run[i].behaviors[b]]
        first = per_run[idxs[0]].behaviors[b]
        stats[b] = BehaviorStat(
            behavior=b,
            runs_seen=len(idxs),
            total_runs=total,
            events=len(pairs),
            evidence=[e.raw for e, _ in first[:MAX_EVIDENCE]],
            attribution=strongest([a for _, a in pairs]),
        )

    # The download phase runs once per version.
    dl = info.get("download")
    if dl and dl.get("result"):
        ctx = PathContext.from_dict(dl["paths"])
        nr, _ = _process_phase(vdir / dl["result"]["trace"], "download", ctx, None, warnings)
        dropped.update(nr.dropped)
        for b, pairs in nr.behaviors.items():
            stats[b] = BehaviorStat(
                b,
                1,
                1,
                len(pairs),
                [e.raw for e, _ in pairs[:MAX_EVIDENCE]],
                strongest([a for _, a in pairs]),
            )

    wheelhouse = vdir / "wheelhouse"
    return VersionProfile(
        name=info["package"],
        version=info["version"],
        path=vdir,
        runs=total,
        stats=stats,
        inventory=inventory,
        decoys=decoys,
        network_isolated=isolated,
        wheelhouse=wheelhouse if wheelhouse.is_dir() else None,
        run_info=run_info,
        dropped=dropped,
        warnings=warnings,
    )


# --- diff and grouping ---------------------------------------------------------


def group_key(b: Behavior) -> str:
    """Related behaviors share a key: same directory, destination or program."""
    t = b.target
    if b.kind == "dns":
        labels = t.split(".")
        return "dns " + ".".join(labels[-2:]) if len(labels) >= 2 else "dns " + t
    if b.kind in ("connect", "bind"):
        if t.startswith("unix:"):
            return t
        host = t.rsplit(":", 1)[0]
        return host
    if b.kind == "exec":
        return posixpath.basename(t)
    for token in ("$SITE/", "$HOME/", "$VENV/", "$WHEELHOUSE/"):
        if t.startswith(token):
            head = t[len(token) :].split("/", 1)
            return token + head[0] if len(head) > 1 else token.rstrip("/")
    return posixpath.dirname(t) or t


@dataclass
class Finding:
    rules: list[Rule]  # all matching rules, most severe first
    status: str  # added | present
    stat: BehaviorStat
    version: str
    chain: list[str] | None
    decoy: bool
    change_id: str = ""

    @property
    def rule(self) -> Rule:
        return self.rules[0]

    @property
    def severity(self) -> str:
        return self.rule.severity

    def to_dict(self) -> dict:
        a = self.stat.attribution
        return {
            "rule": self.rule.summary(),
            "also_matched": [r.id for r in self.rules[1:]],
            "status": self.status,
            "change": self.change_id,
            "version": self.version,
            "observed": {
                **self.stat.behavior.to_dict(),
                "runs_seen": self.stat.runs_seen,
                "total_runs": self.stat.total_runs,
                "stable": self.stat.stable,
                "evidence": self.stat.evidence,
                "decoy_touched": self.decoy,
            },
            "attribution": {**a.to_dict(), "chain": self.chain},
            "assessed": {"severity": self.severity, "reason": self.rule.rationale},
        }


@dataclass
class Change:
    id: str
    status: str  # added | removed | present
    family: str
    phase: str
    group: str
    items: list[BehaviorStat]
    findings: list[Finding] = field(default_factory=list)

    @property
    def severity(self) -> str | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=SEVERITY_RANK.__getitem__)

    @property
    def stability(self) -> str:
        stable = sum(1 for s in self.items if s.stable)
        if stable == len(self.items):
            return "stable"
        return "unstable" if stable == 0 else "mixed"

    @property
    def attribution(self) -> Attribution:
        return strongest([s.attribution for s in self.items])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "status": self.status,
            "family": self.family,
            "phase": self.phase,
            "group": self.group,
            "severity": self.severity,
            "stability": self.stability,
            "attribution": self.attribution.to_dict(),
            "behaviors": [s.to_dict() for s in self.items],
            "findings": [f.rule.id for f in self.findings],
        }


def _make_changes(stats: list[BehaviorStat], status: str) -> list[Change]:
    groups: dict[tuple[str, str, str], list[BehaviorStat]] = {}
    for s in stats:
        b = s.behavior
        groups.setdefault((b.family, b.phase, group_key(b)), []).append(s)
    return [
        Change("", status, fam, phase, grp, sorted(items, key=lambda s: s.behavior))
        for (fam, phase, grp), items in groups.items()
    ]


def _evaluate(
    changes: list[Change], rules: RuleSet, profile: VersionProfile, status: str, root: str
) -> list[Finding]:
    findings = []
    for ch in changes:
        if ch.status != status:
            continue
        for s in ch.items:
            matched = rules.match(s.behavior)
            if not matched:
                continue
            dist = s.attribution.dist
            chain = None
            if dist and profile.inventory:
                chain = profile.inventory.dependency_chain(root, dist)
            f = Finding(
                rules=matched,
                status=status,
                stat=s,
                version=profile.version,
                chain=chain,
                decoy=s.behavior.target in profile.decoys,
            )
            ch.findings.append(f)
            findings.append(f)
    return findings


def _number(changes: list[Change]) -> None:
    def order(c: Change):
        sev = SEVERITY_RANK[c.severity] if c.severity else -1
        return (c.status != "added", -sev, c.family, c.phase, c.group)

    changes.sort(key=order)
    for i, c in enumerate(changes, start=1):
        c.id = f"C{i:03d}"
        for f in c.findings:
            f.change_id = c.id


# --- the report model ------------------------------------------------------------


@dataclass
class Report:
    mode: str  # diff | scan
    package: str
    new: VersionProfile
    old: VersionProfile | None
    changes: list[Change]
    findings: list[Finding]
    static_signals: list[StaticSignal]
    artifacts: dict[str, dict]
    rules_loaded: int
    unchanged: int = 0
    limits: list[str] = field(default_factory=lambda: list(LIMITS))

    @property
    def max_severity(self) -> str | None:
        sevs = [f.severity for f in self.findings] + [s.severity for s in self.static_signals]
        return max(sevs, key=SEVERITY_RANK.__getitem__) if sevs else None

    def severity_counts(self) -> dict[str, int]:
        c = Counter(f.severity for f in self.findings)
        return {s: c[s] for s in reversed(list(SEVERITY_RANK)) if c[s]}

    def to_dict(self) -> dict:
        from verdelta import __version__

        return {
            "schema": "verdelta.report/1",
            "tool": {"name": "verdelta", "version": __version__},
            "mode": self.mode,
            "package": self.package,
            "versions": {"old": self.old.version if self.old else None, "new": self.new.version},
            "assessed": {
                "max_severity": self.max_severity,
                "findings_by_severity": self.severity_counts(),
                "note": "severity is an assessment by fixed rules, not a verdict",
            },
            "profiles": {
                "old": self.old.summary() if self.old else None,
                "new": self.new.summary(),
            },
            "summary": {
                "added_behaviors": sum(len(c.items) for c in self.changes if c.status == "added"),
                "removed_behaviors": sum(
                    len(c.items) for c in self.changes if c.status == "removed"
                ),
                "unchanged_behaviors": self.unchanged,
                "changes": len(self.changes),
                "rules_loaded": self.rules_loaded,
            },
            "findings": [f.to_dict() for f in self.findings],
            "changes": [c.to_dict() for c in self.changes],
            "static": {
                "artifacts": self.artifacts,
                "signals": [s.to_dict() for s in self.static_signals],
            },
            "limits": self.limits,
        }


def _artifact(profile: VersionProfile) -> ArtifactInfo | None:
    if not profile.wheelhouse:
        return None
    path = find_artifact(profile.wheelhouse, profile.name, profile.version)
    return inspect_artifact(path) if path else None


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK[f.severity], f.change_id, f.rule.id, f.stat.behavior),
    )


def diff(
    old: VersionProfile, new: VersionProfile, rules: RuleSet, allow_rename: bool = False
) -> Report:
    """Compare two versions. ``allow_rename`` permits a reference package with another
    name, e.g. a typosquat compared against the package it imitates."""
    if canonical_name(old.name) != canonical_name(new.name) and not allow_rename:
        raise AnalysisError(f"comparing different packages: {old.name} vs {new.name}")
    added = [s for b, s in new.stats.items() if b not in old.stats]
    removed = [s for b, s in old.stats.items() if b not in new.stats]
    unchanged = sum(1 for b in new.stats if b in old.stats)
    changes = _make_changes(added, "added") + _make_changes(removed, "removed")
    findings = _evaluate(changes, rules, new, "added", new.name)
    _number(changes)

    signals: list[StaticSignal] = []
    artifacts: dict[str, dict] = {}
    a_old, a_new = _artifact(old), _artifact(new)
    if a_old:
        artifacts["old"] = a_old.to_dict()
    if a_new:
        artifacts["new"] = a_new.to_dict()
    if a_old and a_new:
        signals = compare_artifacts(a_old, a_new)

    return Report(
        mode="diff",
        package=new.name,
        new=new,
        old=old,
        changes=changes,
        findings=_sort_findings(findings),
        static_signals=signals,
        artifacts=artifacts,
        rules_loaded=len(rules),
        unchanged=unchanged,
    )


def scan(profile: VersionProfile, rules: RuleSet) -> Report:
    """Judge one version on its own -- the single-version baseline (SRS EV-02)."""
    changes = _make_changes(list(profile.stats.values()), "present")
    findings = _evaluate(changes, rules, profile, "present", profile.name)
    _number(changes)
    art = _artifact(profile)
    return Report(
        mode="scan",
        package=profile.name,
        new=profile,
        old=None,
        changes=changes,
        findings=_sort_findings(findings),
        static_signals=single_signals(art) if art else [],
        artifacts={"new": art.to_dict()} if art else {},
        rules_loaded=len(rules),
    )

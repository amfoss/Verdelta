"""``verdelta check``: the whole-update view.

Given two dependency files (before and after an update), find every changed pin,
trace old and new of each one, and roll the per-package reports up into a single
result -- the thing a CI job or a reviewer wants to look at.

Traces are reused: a version that is already in ``--out`` (written by an earlier
``check``, ``diff`` or ``trace``) is not traced again, so a lock file with ten
changed pins costs ten traces the first time and zero the next.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from verdelta import __version__
from verdelta.analysis import AnalysisError, Report, diff, load_profile, scan
from verdelta.inventory import canonical_name
from verdelta.lockfile import PinChange, PinSet, compare_pins
from verdelta.rules import SEVERITY_RANK, RuleSet


@dataclass
class PackageResult:
    change: PinChange
    report: Report | None = None  # diff (changed) or scan (added)
    error: str | None = None
    reused: list[str] = field(default_factory=list)  # versions found already traced
    seconds: float = 0.0

    @property
    def status(self) -> str:
        if self.error:
            return "error"
        if self.change.kind == "removed":
            return "removed"
        if self.report and self.report.max_severity:
            return f"findings:{self.report.max_severity}"
        return "clean"

    @property
    def max_severity(self) -> str | None:
        return self.report.max_severity if self.report else None


@dataclass
class CheckReport:
    old_file: str
    new_file: str
    changes: list[PinChange]
    results: list[PackageResult]
    rules_loaded: int
    unpinned: list[str] = field(default_factory=list)

    @property
    def max_severity(self) -> str | None:
        sevs = [r.max_severity for r in self.results if r.max_severity]
        return max(sevs, key=SEVERITY_RANK.__getitem__) if sevs else None

    @property
    def errors(self) -> list[PackageResult]:
        return [r for r in self.results if r.error]

    def to_dict(self) -> dict:
        return {
            "schema": "verdelta.check/1",
            "tool": {"name": "verdelta", "version": __version__},
            "files": {"old": self.old_file, "new": self.new_file},
            "assessed": {
                "max_severity": self.max_severity,
                "note": "severity is an assessment by fixed rules, not a verdict",
            },
            "summary": {
                "changed_pins": len(self.changes),
                "traced": sum(1 for r in self.results if r.report),
                "errors": len(self.errors),
                "unpinned_skipped": len(self.unpinned),
                "rules_loaded": self.rules_loaded,
            },
            "packages": [
                {
                    "name": r.change.name,
                    "kind": r.change.kind,
                    "old": r.change.old,
                    "new": r.change.new,
                    "status": r.status,
                    "max_severity": r.max_severity,
                    "reused_traces": r.reused,
                    "seconds": round(r.seconds, 1),
                    "error": r.error,
                    "report": r.report.to_dict() if r.report else None,
                }
                for r in self.results
            ],
            "unpinned": self.unpinned,
        }


def _existing_trace(out_dir: Path, name: str, version: str) -> Path | None:
    vdir = out_dir / f"{canonical_name(name)}-{version}"
    return vdir if (vdir / "version.json").exists() else None


def run_check(
    old: PinSet,
    new: PinSet,
    out_dir: Path,
    rules: RuleSet,
    tracer=None,
    *,
    reuse: bool = True,
    log=lambda m: None,
) -> CheckReport:
    """Trace (or reuse) every changed pin and analyse it.

    ``tracer`` may be None (``--analyze-only``): then only packages whose traces are
    already in ``out_dir`` are analysed, and the rest are reported as errors instead
    of being silently skipped.
    """
    changes = compare_pins(old, new)
    results: list[PackageResult] = []
    for ch in changes:
        res = PackageResult(change=ch)
        results.append(res)
        if ch.kind == "removed":
            continue  # nothing new runs; still listed so the reader sees it
        started = time.monotonic()
        try:
            dirs: list[Path] = []
            for version in [v for v in (ch.old, ch.new) if v]:
                found = _existing_trace(out_dir, ch.name, version) if reuse else None
                if found:
                    res.reused.append(version)
                    log(f"{ch.name}=={version}: reusing {found}")
                    dirs.append(found)
                elif tracer is None:
                    raise AnalysisError(
                        f"no trace for {ch.name}=={version} in {out_dir} (run without "
                        "--analyze-only inside the VM)"
                    )
                else:
                    dirs.append(tracer.trace_version(ch.name, version))
            if ch.kind == "changed":
                res.report = diff(load_profile(dirs[0]), load_profile(dirs[1]), rules)
            else:  # added: no old version to compare against, judge it alone
                res.report = scan(load_profile(dirs[0]), rules)
        except Exception as exc:  # one bad package must not hide the others
            res.error = f"{type(exc).__name__}: {exc}"
            log(f"{ch.label()}: {res.error}")
        res.seconds = time.monotonic() - started
    return CheckReport(
        old_file=str(old.path),
        new_file=str(new.path),
        changes=changes,
        results=results,
        rules_loaded=len(rules),
        unpinned=sorted(set(old.unpinned) | set(new.unpinned)),
    )


# --- rendering ---------------------------------------------------------------------------


def _status_cell(r: PackageResult) -> str:
    if r.error:
        return "error"
    if r.change.kind == "removed":
        return "removed, nothing to run"
    sev = r.max_severity
    return f"**{sev.upper()}**" if sev else "no findings"


def render_text(cr: CheckReport) -> str:
    out: list[str] = []
    w = out.append
    w(f"verdelta check: {cr.old_file} -> {cr.new_file}")
    w(f"{len(cr.changes)} changed pin(s), rules: {cr.rules_loaded}")
    w("")
    if not cr.changes:
        w("No pinned dependency changed.")
    for r in cr.results:
        w(f"  {r.change.label():<48} {_status_cell(r).replace('**', '')}")
        if r.error:
            w(f"      {r.error}")
        elif r.report:
            for f in r.report.findings[:5]:
                label = f.stat.behavior.label()
                w(f"      [{f.severity.upper()}] {f.rule.id} {f.rule.title}: {label}")
            extra = len(r.report.findings) - 5
            if extra > 0:
                w(f"      ... {extra} more")
    if cr.unpinned:
        w("")
        w(f"skipped {len(cr.unpinned)} unpinned requirement(s): " + ", ".join(cr.unpinned[:8]))
    w("")
    w(f"assessed severity: {(cr.max_severity or 'none').upper()}")
    return "\n".join(out) + "\n"


def render_markdown(cr: CheckReport) -> str:
    out: list[str] = []
    w = out.append
    sev = cr.max_severity
    w(f"# verdelta check: `{cr.old_file}` → `{cr.new_file}`")
    w("")
    w(
        f"*verdelta {__version__} · {len(cr.changes)} changed pin(s) · "
        f"{cr.rules_loaded} rules · assessed severity: **{(sev or 'none').upper()}***"
    )
    w("")
    w("| package | old | new | result |")
    w("|---|---|---|---|")
    for r in cr.results:
        c = r.change
        w(f"| `{c.name}` | {c.old or '—'} | {c.new or '—'} | {_status_cell(r)} |")
    w("")
    for r in cr.results:
        if not r.report or not r.report.findings:
            continue
        rep = r.report
        w(f"## `{r.change.name}` {r.change.old or '(new)'} → {r.change.new}")
        w("")
        for f in rep.findings[:10]:
            label = f.stat.behavior.label()
            w(f"- **[{f.severity.upper()}] {f.rule.id} {f.rule.title}** — `{label}`")
            if f.stat.evidence:
                w(f"  - evidence: `{f.stat.evidence[0][:160]}`")
        if len(rep.findings) > 10:
            w(f"- … {len(rep.findings) - 10} more findings in the JSON report")
        w("")
    if cr.errors:
        w("## Not analysed")
        w("")
        for r in cr.errors:
            w(f"- `{r.change.label()}`: {r.error}")
        w("")
    if cr.unpinned:
        w("## Skipped (not pinned to an exact version)")
        w("")
        w(", ".join(f"`{u}`" for u in cr.unpinned))
        w("")
    w("*Severity comes from fixed rules and is a judgment, not proof; observed events are facts.*")
    return "\n".join(out) + "\n"

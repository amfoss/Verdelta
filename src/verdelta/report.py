"""Render a Report for people (terminal, Markdown) and machines (JSON).

Every finding is printed in the same five parts (SRS FR-17/18):

    observed   what happened, in which phase, how stable       <- fact
    caused by  which distribution, how we know, how sure       <- fact + method
    evidence   the raw strace line(s)                          <- fact
    assessed   why the rule considers it risky                 <- judgment
    severity   in the header, labelled as an assessment        <- judgment
"""

from __future__ import annotations

import json
import textwrap
from collections import OrderedDict

from verdelta import __version__
from verdelta.analysis import Change, Finding, Report

_EVIDENCE_WIDTH = 150
_SHOW_EVIDENCE = 2


def _clip(text: str, width: int = _EVIDENCE_WIDTH) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def _caused_by(f: Finding) -> str:
    a = f.stat.attribution
    who = a.label()
    via = ""
    if f.chain and len(f.chain) > 1:
        via = "  via " + " -> ".join(f.chain)
    elif a.dist and f.chain is None and a.method not in ("installer", "none"):
        via = "  (not in the requirement tree of the analysed package)"
    how = "" if a.method == "none" else f"  [{a.method}, {a.confidence} confidence]"
    return f"{who}{via}{how}"


def _observed_meta(f: Finding) -> str:
    s = f.stat
    stab = "stable" if s.stable else "UNSTABLE"
    parts = [f"{s.behavior.phase} phase", f"seen in {s.runs_seen}/{s.total_runs} runs ({stab})"]
    if f.status == "added":
        parts.insert(1, f"new in {f.version}")
    if f.decoy:
        parts.append("DECOY credential touched")
    return " · ".join(parts)


def _group_findings(findings: list[Finding]) -> list[list[Finding]]:
    """Collapse findings with the same rule in the same change."""
    groups: OrderedDict[tuple[str, str], list[Finding]] = OrderedDict()
    for f in findings:
        groups.setdefault((f.change_id, f.rule.id), []).append(f)
    return list(groups.values())


def _visible_other_changes(report: Report) -> tuple[list[Change], int]:
    others = [c for c in report.changes if not c.findings]
    shown = [c for c in others if c.family != "probe"]
    return shown, len(others) - len(shown)


# --- text ----------------------------------------------------------------------


def render_text(report: Report) -> str:
    out: list[str] = []
    w = out.append
    new, old = report.new, report.old
    if report.mode == "diff" and old:
        versions = f"{old.version} -> {new.version}"
        w(f"verdelta {__version__} · behavior diff · {report.package} {versions}")
        w(
            f"runs: {old.runs} old / {new.runs} new · network isolated: "
            f"{'yes' if old.network_isolated and new.network_isolated else 'NO'} · "
            f"decoys: {'yes' if new.decoys else 'no'} · rules: {report.rules_loaded}"
        )
    else:
        w(f"verdelta {__version__} · single-version scan · {report.package} {new.version}")
        w(
            f"runs: {new.runs} · network isolated: {'yes' if new.network_isolated else 'NO'} · "
            f"decoys: {'yes' if new.decoys else 'no'} · rules: {report.rules_loaded}"
        )
    w("")
    sev = report.max_severity
    counts = report.severity_counts()
    count_text = " · ".join(f"{k} {v}" for k, v in counts.items()) or "no rule findings"
    w(f"ASSESSED  {(sev or 'none').upper()}   ({count_text})")
    w("          severity comes from fixed, documented rules; it is a judgment, not proof.")
    w("")

    title = (
        f"FINDINGS  behavior added in {new.version} that a rule flags"
        if report.mode == "diff"
        else "FINDINGS  behavior of this version that a rule flags"
    )
    w(title)
    w("-" * 78)
    if not report.findings:
        w("  none")
    for n, group in enumerate(_group_findings(report.findings), start=1):
        f = group[0]
        w(f"{n:>2}. [{f.severity.upper()}] {f.rule.id}  {f.rule.title}   ({f.change_id})")
        w(f"    observed   {f.stat.behavior.label()}")
        w(f"               {_observed_meta(f)}")
        if len(group) > 1:
            more = ", ".join(g.stat.behavior.target for g in group[1:4])
            extra = f" and {len(group) - 4} more" if len(group) > 4 else ""
            w(f"               + {len(group) - 1} similar: {more}{extra}")
        w(f"    caused by  {_caused_by(f)}")
        for i, line in enumerate(f.stat.evidence[:_SHOW_EVIDENCE]):
            w(f"    {'evidence' if i == 0 else '':<10} {_clip(line)}")
        wrapped = textwrap.wrap(f.rule.rationale, 66)
        for i, line in enumerate(wrapped):
            w(f"    {'assessed' if i == 0 else '':<10} {line}")
        if len(f.rules) > 1:
            w(f"    {'also':<10} {', '.join(r.id for r in f.rules[1:])}")
        w("")

    shown, hidden = _visible_other_changes(report)
    if report.mode == "diff":
        w("OTHER CHANGES  (no rule matched; + added, - removed)")
        w("-" * 78)
        if not shown:
            w("  none")
        for c in shown:
            mark = "+" if c.status == "added" else "-"
            n_items = len(c.items)
            w(
                f"  {mark} {c.id} {c.family:<8} {c.phase:<8} {_clip(c.group, 40):<40} "
                f"{n_items} behavior{'s' if n_items != 1 else ''} · {c.stability} · "
                f"{c.attribution.label()}"
            )
        if hidden:
            w(f"  ({hidden} probe-only change{'s' if hidden != 1 else ''} hidden; see JSON)")
        w("")

    if report.static_signals or report.artifacts:
        w("STATIC SIGNALS  (from package metadata and setup.py; nothing executed)")
        w("-" * 78)
        if not report.static_signals:
            w("  none")
        for s in report.static_signals:
            w(f"  [{s.severity}] {s.id} {s.title}: {_clip(s.detail, 80)}")
            for ev in s.evidence[:3]:
                w(f"         {_clip(ev, 100)}")
        w("")

    warnings = (old.warnings if old else []) + new.warnings
    if warnings:
        w("WARNINGS")
        w("-" * 78)
        for msg in warnings[:20]:
            w(f"  ! {msg}")
        if len(warnings) > 20:
            w(f"  ! ... {len(warnings) - 20} more in JSON")
        w("")

    w("LIMITS")
    w("-" * 78)
    for lim in report.limits:
        for i, line in enumerate(textwrap.wrap(lim, 74)):
            w(f"  {'-' if i == 0 else ' '} {line}")
    return "\n".join(out) + "\n"


# --- markdown ------------------------------------------------------------------


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|")


def render_markdown(report: Report) -> str:
    new, old = report.new, report.old
    out: list[str] = []
    w = out.append
    if report.mode == "diff" and old:
        w(f"# verdelta report: `{report.package}` {old.version} → {new.version}")
    else:
        w(f"# verdelta scan: `{report.package}` {new.version}")
    w("")
    w(
        f"*verdelta {__version__} · runs: {(str(old.runs) + ' / ') if old else ''}{new.runs} · "
        f"network isolated: {'yes' if new.network_isolated else '**no**'} · "
        f"decoys: {'yes' if new.decoys else 'no'} · rules: {report.rules_loaded}*"
    )
    w("")
    sev = report.max_severity
    counts = ", ".join(f"{k}: {v}" for k, v in report.severity_counts().items()) or "none"
    w(
        f"**Assessed severity: {(sev or 'none').upper()}** ({counts}). "
        "Severity comes from fixed rules and is a judgment, not proof; "
        "the observed events are facts."
    )
    w("")
    w("## Findings")
    w("")
    if not report.findings:
        w("No rule matched.")
    for group in _group_findings(report.findings):
        f = group[0]
        w(f"### [{f.severity.upper()}] {f.rule.id} — {f.rule.title} ({f.change_id})")
        w("")
        w(f"- **Observed:** `{f.stat.behavior.label()}` — {_observed_meta(f)}")
        if len(group) > 1:
            w(f"- **Similar:** {', '.join('`' + g.stat.behavior.target + '`' for g in group[1:6])}")
        w(f"- **Caused by:** {_caused_by(f)}")
        w(f"- **Assessed:** {f.rule.rationale}")
        if len(f.rules) > 1:
            w(f"- **Also matched:** {', '.join(r.id for r in f.rules[1:])}")
        w("")
        w("```text")
        for line in f.stat.evidence[:3]:
            w(_clip(line, 220))
        w("```")
        w("")
    if report.mode == "diff":
        shown, hidden = _visible_other_changes(report)
        w("## Other changes")
        w("")
        if shown:
            w("| id | status | kind | phase | group | behaviors | stability | caused by |")
            w("|---|---|---|---|---|---|---|---|")
            for c in shown:
                w(
                    f"| {c.id} | {c.status} | {c.family} | {c.phase} | `{_md_escape(c.group)}` | "
                    f"{len(c.items)} | {c.stability} | {c.attribution.label()} |"
                )
        else:
            w("None.")
        if hidden:
            w(f"\n{hidden} probe-only changes hidden (see JSON).")
        w("")
    if report.static_signals:
        w("## Static signals")
        w("")
        for s in report.static_signals:
            w(f"- **[{s.severity}] {s.id} {s.title}:** {_md_escape(s.detail)}")
        w("")
    w("## Limits")
    w("")
    for lim in report.limits:
        w(f"- {lim}")
    return "\n".join(out) + "\n"


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n"

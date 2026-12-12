"""Command-line interface for verdelta.

    verdelta doctor                          is this machine ready (and safe) to trace?
    verdelta trace  NAME==VER                record install + import behavior (VM only)
    verdelta diff   NAME OLD NEW             trace both versions and report the delta
    verdelta check  OLD_FILE NEW_FILE        every changed pin between two lock files, one report
    verdelta analyze OLD_DIR NEW_DIR         report from saved traces (works anywhere)
    verdelta scan   VERSION_DIR              judge one version alone (baseline mode)
    verdelta eval   MANIFEST                 detection / false-alarm numbers on a labelled set
    verdelta static OLD_FILE NEW_FILE        compare two wheels/sdists without running them
    verdelta rules  list|show|test           inspect and self-test the rule set
    verdelta parse  TRACE                    debug: print parsed events of one trace

Exit codes: 0 analysis completed · 2 bad input · 3 analysis failed ·
4 a finding reached --fail-on severity.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from verdelta import __version__

EXIT_OK, EXIT_INPUT, EXIT_FAILED, EXIT_FINDINGS = 0, 2, 3, 4


def parse_spec(spec: str) -> tuple[str, str]:
    """Split 'name==version' into (name, version).

    We require an exact pinned version: tracing 'requests' without a pin
    would silently trace whatever pip resolves today, making runs
    non-reproducible -- and reproducibility is the whole product.
    """
    name, sep, version = spec.partition("==")
    if not sep or not name or not version:
        raise argparse.ArgumentTypeError(
            f"expected name==version (e.g. requests==2.31.0), got {spec!r}"
        )
    return name, version


# --- argument groups --------------------------------------------------------------


def _add_trace_options(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("tracing")
    g.add_argument(
        "-o",
        "--out",
        default="verdelta-out",
        type=Path,
        help="directory for traces (default: verdelta-out)",
    )
    g.add_argument(
        "-n",
        "--runs",
        type=int,
        default=3,
        help="clean runs per version, to separate stable from flaky behavior (default: 3)",
    )
    g.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="seconds per phase before the run is killed (default: 300)",
    )
    g.add_argument(
        "--decoys",
        action="store_true",
        help="plant fake credentials in the sandbox HOME to expose secret hunting",
    )
    g.add_argument(
        "--allow-network",
        action="store_true",
        help="do NOT block the network during install/import (not recommended)",
    )
    g.add_argument(
        "--unsafe-allow-host",
        action="store_true",
        help="run even if no virtual machine is detected (dangerous)",
    )
    g.add_argument(
        "--find-links",
        action="append",
        default=[],
        metavar="DIR",
        help="extra local directory of packages for pip (repeatable)",
    )
    g.add_argument("--index-url", help="alternative package index URL")
    g.add_argument(
        "--only-binary",
        action="store_true",
        help="only use wheels (skips sdist build code entirely)",
    )
    g.add_argument(
        "--no-index",
        action="store_true",
        help="take the package and its dependencies only from --find-links (offline samples)",
    )
    g.add_argument(
        "--no-pypi-check",
        action="store_true",
        help="skip checking that the versions exist on PyPI first",
    )


def _add_report_options(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("reporting")
    g.add_argument("--json", type=Path, metavar="FILE", help="also write the JSON report here")
    g.add_argument("--markdown", type=Path, metavar="FILE", help="also write a Markdown report")
    g.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="what to print on stdout (default: text)",
    )
    g.add_argument(
        "--rules-dir",
        action="append",
        default=[],
        type=Path,
        metavar="DIR",
        help="load additional rule files from DIR (repeatable)",
    )
    g.add_argument("--no-builtin-rules", action="store_true", help="use only --rules-dir rules")
    g.add_argument(
        "--fail-on",
        choices=["info", "low", "medium", "high", "critical"],
        help="exit with code 4 if any finding reaches this severity",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verdelta",
        description="See what changed in a Python package update, and why, before you trust it.",
    )
    parser.add_argument("--version", action="version", version=f"verdelta {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="check that this machine can trace safely")

    p = sub.add_parser("trace", help="install and import one version under strace")
    p.add_argument("package", type=parse_spec, help="exact spec, e.g. requests==2.31.0")
    _add_trace_options(p)

    p = sub.add_parser("diff", help="trace two versions and report what changed")
    p.add_argument("name", help="package name, e.g. requests")
    p.add_argument("old", help="the version you have now")
    p.add_argument("new", help="the version you are considering")
    _add_trace_options(p)
    _add_report_options(p)

    p = sub.add_parser(
        "check",
        help="trace every changed pin between two requirement/lock files, one rolled-up report",
    )
    p.add_argument("old_file", type=Path, help="requirements.txt / uv.lock / poetry.lock before")
    p.add_argument("new_file", type=Path, help="the same file after the update")
    p.add_argument(
        "--analyze-only",
        action="store_true",
        help="only use traces already in --out; never run package code",
    )
    p.add_argument(
        "--no-reuse",
        action="store_true",
        help="trace again even if a version is already in --out",
    )
    _add_trace_options(p)
    _add_report_options(p)

    p = sub.add_parser("analyze", help="report the difference between two saved traces")
    p.add_argument("old_dir", type=Path, help="directory written by 'verdelta trace' (old)")
    p.add_argument("new_dir", type=Path, help="directory written by 'verdelta trace' (new)")
    _add_report_options(p)

    p = sub.add_parser("scan", help="judge one traced version on its own (baseline)")
    p.add_argument("version_dir", type=Path)
    _add_report_options(p)

    p = sub.add_parser("eval", help="measure detection and false alarms on a labelled set")
    p.add_argument("manifest", type=Path, help="dataset manifest (TOML), see docs/evaluation.md")
    p.add_argument(
        "--analyze-only",
        action="store_true",
        help="only use traces already in --out; never run package code",
    )
    p.add_argument("--results", type=Path, default=Path("eval-results.json"), metavar="FILE")
    p.add_argument("--report", type=Path, metavar="FILE", help="write the Markdown summary here")
    p.add_argument(
        "--threshold",
        choices=["low", "medium", "high", "critical"],
        default="high",
        help="severity at which an update counts as flagged in the summary (default: high)",
    )
    p.add_argument("--rules-dir", action="append", default=[], type=Path, metavar="DIR")
    p.add_argument("--no-builtin-rules", action="store_true")
    _add_trace_options(p)

    p = sub.add_parser("static", help="compare two package files without running them")
    p.add_argument("old_file", type=Path)
    p.add_argument("new_file", type=Path)
    p.add_argument("--json", action="store_true", help="print JSON")

    p = sub.add_parser("rules", help="list, show or self-test detection rules")
    p.add_argument("action", choices=["list", "show", "test"])
    p.add_argument("rule_id", nargs="?", help="rule id for 'show'")
    p.add_argument("--rules-dir", action="append", default=[], type=Path, metavar="DIR")
    p.add_argument("--no-builtin-rules", action="store_true")
    p.add_argument("--markdown", action="store_true", help="list as a Markdown table")

    p = sub.add_parser("parse", help="debug: print the events parsed from one strace file")
    p.add_argument("trace", type=Path)
    p.add_argument("--cwd", help="initial working directory for relative paths")
    p.add_argument("--kinds", help="comma-separated kinds to show (default: all)")
    return parser


# --- commands -------------------------------------------------------------------


def _err(msg: str) -> None:
    print(f"verdelta: {msg}", file=sys.stderr)


def _load_rules(args):
    from verdelta.rules import RuleSet

    return RuleSet.load(args.rules_dir, builtin=not args.no_builtin_rules)


def _emit(report, args) -> int:
    from verdelta.report import render_json, render_markdown, render_text
    from verdelta.rules import SEVERITY_RANK

    if args.json:
        args.json.write_text(render_json(report))
    if args.markdown:
        args.markdown.write_text(render_markdown(report))
    render = {"text": render_text, "json": render_json, "markdown": render_markdown}
    sys.stdout.write(render[args.format](report))
    if args.json or args.markdown:
        written = [str(p) for p in (args.json, args.markdown) if p]
        print(f"\nwritten: {', '.join(written)}", file=sys.stderr)
    sev = report.max_severity
    if args.fail_on and sev and SEVERITY_RANK[sev] >= SEVERITY_RANK[args.fail_on]:
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_doctor(args) -> int:
    from verdelta.sandbox import environment_checks

    ok = True
    for c in environment_checks():
        mark = "ok " if c.ok else ("!! " if c.required else "-- ")
        print(f"  [{mark}] {c.name:<18} {c.detail}")
        ok = ok and (c.ok or not c.required)
    print("\nready to trace" if ok else "\nNOT ready to trace (fix the [!!] items)")
    return EXIT_OK if ok else EXIT_FAILED


def _tracer(args):
    from verdelta.tracer import TraceOptions, Tracer

    opts = TraceOptions(
        out_dir=args.out.resolve(),
        runs=args.runs,
        timeout=args.timeout,
        decoys=args.decoys,
        isolate_network=not args.allow_network,
        unsafe_allow_host=args.unsafe_allow_host,
        find_links=args.find_links,
        index_url=args.index_url,
        only_binary=args.only_binary,
        no_index=args.no_index,
    )
    return Tracer(opts, log=lambda m: print(m, file=sys.stderr))


def _check_versions(name: str, versions: list[str], args) -> bool:
    if args.no_pypi_check or args.find_links or args.index_url:
        return True
    from verdelta.pypi import check_release

    ok = True
    for v in versions:
        exists, msg = check_release(name, v)
        print(f"  {msg}", file=sys.stderr)
        if exists is False:
            ok = False
    return ok


def cmd_trace(args) -> int:
    from verdelta.sandbox import SandboxError
    from verdelta.tracer import TraceError

    name, version = args.package
    if args.runs < 1:
        _err("--runs must be at least 1")
        return EXIT_INPUT
    if not _check_versions(name, [version], args):
        return EXIT_INPUT
    try:
        vdir = _tracer(args).trace_version(name, version)
    except (SandboxError, TraceError) as exc:
        _err(str(exc))
        return EXIT_FAILED
    print(vdir)
    return EXIT_OK


def cmd_diff(args) -> int:
    from verdelta.analysis import AnalysisError, diff, load_profile
    from verdelta.sandbox import SandboxError
    from verdelta.tracer import TraceError

    if args.old == args.new:
        _err("old and new versions are the same")
        return EXIT_INPUT
    if args.runs < 1:
        _err("--runs must be at least 1")
        return EXIT_INPUT
    if not _check_versions(args.name, [args.old, args.new], args):
        return EXIT_INPUT
    try:
        rules = _load_rules(args)
        tracer = _tracer(args)
        old_dir = tracer.trace_version(args.name, args.old)
        new_dir = tracer.trace_version(args.name, args.new)
        report = diff(load_profile(old_dir), load_profile(new_dir), rules)
    except (SandboxError, TraceError, AnalysisError, ValueError) as exc:
        _err(str(exc))
        return EXIT_FAILED
    return _emit(report, args)


def cmd_analyze(args) -> int:
    from verdelta.analysis import AnalysisError, diff, load_profile

    for d in (args.old_dir, args.new_dir):
        if not (d / "version.json").exists():
            _err(f"{d} is not a directory written by 'verdelta trace' (no version.json)")
            return EXIT_INPUT
    try:
        rules = _load_rules(args)
        report = diff(load_profile(args.old_dir), load_profile(args.new_dir), rules)
    except (AnalysisError, ValueError) as exc:
        _err(str(exc))
        return EXIT_FAILED
    return _emit(report, args)


def cmd_scan(args) -> int:
    from verdelta.analysis import AnalysisError, load_profile, scan

    if not (args.version_dir / "version.json").exists():
        _err(f"{args.version_dir} is not a directory written by 'verdelta trace'")
        return EXIT_INPUT
    try:
        report = scan(load_profile(args.version_dir), _load_rules(args))
    except (AnalysisError, ValueError) as exc:
        _err(str(exc))
        return EXIT_FAILED
    return _emit(report, args)


def cmd_eval(args) -> int:
    from verdelta.evaluation import (
        ManifestError,
        evaluate,
        load_manifest,
        render_markdown,
        summarize,
    )
    from verdelta.rules import RuleError
    from verdelta.sandbox import SandboxError

    try:
        dataset = load_manifest(args.manifest)
        rules = _load_rules(args)
    except (ManifestError, RuleError) as exc:
        _err(str(exc))
        return EXIT_INPUT
    tracer = None
    if not args.analyze_only:
        try:
            tracer = _tracer(args)
        except SandboxError as exc:
            _err(f"{exc}\n(use --analyze-only to evaluate traces you already have)")
            return EXIT_FAILED
    results = evaluate(dataset, args.out, rules, tracer, log=lambda m: print(m, file=sys.stderr))
    summary = summarize(dataset, results, len(rules))
    args.results.write_text(json.dumps(summary, indent=2) + "\n")
    markdown = render_markdown(summary, args.threshold)
    if args.report:
        args.report.write_text(markdown)
    sys.stdout.write(markdown)
    print(
        f"\nwritten: {args.results}" + (f", {args.report}" if args.report else ""), file=sys.stderr
    )
    return EXIT_OK


def cmd_static(args) -> int:
    from verdelta.static import compare_files

    for f in (args.old_file, args.new_file):
        if not f.is_file():
            _err(f"no such file: {f}")
            return EXIT_INPUT
    try:
        old, new, signals = compare_files(args.old_file, args.new_file)
    except (OSError, ValueError) as exc:
        _err(f"cannot read artifact: {exc}")
        return EXIT_FAILED
    if args.json:
        print(
            json.dumps(
                {
                    "old": old.to_dict(),
                    "new": new.to_dict(),
                    "signals": [s.to_dict() for s in signals],
                },
                indent=2,
            )
        )
        return EXIT_OK
    print(f"{old.name} {old.version} ({old.kind}) -> {new.name} {new.version} ({new.kind})")
    if not signals:
        print("  no static signals")
    for s in signals:
        print(f"  [{s.severity}] {s.id} {s.title}: {s.detail}")
        for ev in s.evidence[:5]:
            print(f"        {ev}")
    return EXIT_OK


def cmd_rules(args) -> int:
    from verdelta.rules import RuleError

    try:
        rules = _load_rules(args)
    except RuleError as exc:
        _err(f"invalid rule: {exc}")
        return EXIT_INPUT
    if args.action == "list":
        if args.markdown:
            print("| ID | Severity | Category | Title |")
            print("|---|---|---|---|")
            for r in rules:
                print(f"| {r.id} | {r.severity} | {r.category} | {r.title} |")
        else:
            for r in rules:
                print(f"{r.id:<15} {r.severity:<9} {r.category:<18} {r.title}")
            print(f"\n{len(rules)} rules")
        return EXIT_OK
    if args.action == "show":
        r = rules.get(args.rule_id or "")
        if not r:
            _err(f"no rule {args.rule_id!r}")
            return EXIT_INPUT
        print(f"{r.id}  {r.name}  [{r.severity}, {r.category}]  ({r.source})")
        print(f"\n{r.title}\n\nObserves:  {r.description}\nWhy:       {r.rationale}")
        if r.false_positives:
            print(f"Benign:    {r.false_positives}")
        for ref in r.references:
            print(f"Ref:       {ref}")
        print("\nExamples:")
        for b, expect in r.examples:
            print(
                f"  {'match   ' if expect else 'no match'}  {b.kind} {b.phase} {b.target}"
                + (f" | {b.detail}" if b.detail else "")
            )
        return EXIT_OK
    failures = rules.self_test()
    total = sum(len(r.examples) for r in rules)
    for f in failures:
        print(f"FAIL {f}")
    print(f"{total - len(failures)}/{total} rule examples pass ({len(rules)} rules)")
    return EXIT_OK if not failures else EXIT_FAILED


def cmd_parse(args) -> int:
    from verdelta.parser import parse_trace

    if not args.trace.is_file():
        _err(f"no such file: {args.trace}")
        return EXIT_INPUT
    result = parse_trace(args.trace.read_text(errors="replace"), initial_cwd=args.cwd)
    kinds = set(args.kinds.split(",")) if args.kinds else None
    for e in result.events:
        if kinds is None or e.kind in kinds:
            print(
                json.dumps(
                    {
                        "seq": e.seq,
                        "pid": e.pid,
                        "kind": e.kind,
                        "target": e.target,
                        "detail": e.detail,
                    }
                )
            )
    print(
        json.dumps({"stats": result.stats(), "ignored_calls": result.ignored_calls}),
        file=sys.stderr,
    )
    return EXIT_OK


def cmd_check(args) -> int:
    from verdelta.check import render_markdown, render_text, run_check
    from verdelta.lockfile import LockfileError, load_pins
    from verdelta.rules import SEVERITY_RANK, RuleError
    from verdelta.sandbox import SandboxError

    try:
        old, new = load_pins(args.old_file), load_pins(args.new_file)
        rules = _load_rules(args)
    except (LockfileError, RuleError) as exc:
        _err(str(exc))
        return EXIT_INPUT
    if args.runs < 1:
        _err("--runs must be at least 1")
        return EXIT_INPUT
    tracer = None
    if not args.analyze_only:
        try:
            tracer = _tracer(args)
        except SandboxError as exc:
            _err(f"{exc}\n(use --analyze-only to analyse traces you already have)")
            return EXIT_FAILED
    cr = run_check(
        old,
        new,
        args.out.resolve(),
        rules,
        tracer,
        reuse=not args.no_reuse,
        log=lambda m: print(m, file=sys.stderr),
    )
    if args.json:
        args.json.write_text(json.dumps(cr.to_dict(), indent=2) + "\n")
    if args.markdown:
        args.markdown.write_text(render_markdown(cr))
    if args.format == "json":
        print(json.dumps(cr.to_dict(), indent=2))
    elif args.format == "markdown":
        sys.stdout.write(render_markdown(cr))
    else:
        sys.stdout.write(render_text(cr))
    if args.json or args.markdown:
        written = [str(p) for p in (args.json, args.markdown) if p]
        print(f"\nwritten: {', '.join(written)}", file=sys.stderr)
    sev = cr.max_severity
    if args.fail_on and sev and SEVERITY_RANK[sev] >= SEVERITY_RANK[args.fail_on]:
        return EXIT_FINDINGS
    return EXIT_OK


COMMANDS = {
    "doctor": cmd_doctor,
    "trace": cmd_trace,
    "diff": cmd_diff,
    "check": cmd_check,
    "analyze": cmd_analyze,
    "scan": cmd_scan,
    "eval": cmd_eval,
    "static": cmd_static,
    "rules": cmd_rules,
    "parse": cmd_parse,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except KeyboardInterrupt:
        _err("interrupted")
        return EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())

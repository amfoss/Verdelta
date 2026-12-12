# Verdelta

**See what changed in a Python package update, and why, before you trust it.**

Verdelta installs and imports two versions of a PyPI package inside a disposable Linux
VM, records what each one does (files, network, processes) with `strace`, and reports
the **behavioral delta**. For every new behavior it shows which dependency caused it and
the raw system-call evidence behind it. A fixed, documented rule set assesses each one.

```
 1. [CRITICAL] VD-NET-004  Contacts a paste, webhook or tunnelling service   (C001)
    observed   dns discord.com
               import phase · new in 2.0 · seen in 3/3 runs (stable)
    caused by  evil-helper  via demo-pkg -> evil-helper  [import-order, low confidence]
    evidence   200 1733480001.000013 sendto(7, "\x12\x34...\x07discord\x03com...", 29, ...) = -1 ENETUNREACH
    assessed   These services let attackers receive stolen data without running
               their own servers; they are a hallmark of PyPI credential stealers.
```

## Status

Early development (`0.1.0.dev0`). The full pipeline works and is tested against
realistic trace fixtures. It has not yet been run against real malware samples or a
labelled evaluation set (SRS §EV), so no detection or false-alarm numbers are claimed yet.

## How it differs

| | Single-version scanners (PipCanary, OpenSSF package-analysis) | Static scanners (GuardDog) | Verdelta |
|---|---|---|---|
| Observes runtime behavior | yes | no | yes: files, network, DNS, processes |
| Compares two versions | no | no | **yes, the diff is the product** |
| Names the responsible dependency | partial (install-time only) | n/a | **yes, with method and confidence** |
| Shows raw evidence per finding | no | code snippet | **yes, the strace lines** |
| Checks a whole dependency update | no | no | **yes: `verdelta check old.lock new.lock`** |

Details and sources: [docs/gap-verification.md](docs/gap-verification.md).

## Quick start

Tracing runs untrusted code, so it must happen **inside the analysis VM** (see
[docs/vm-setup.md](docs/vm-setup.md)):

```sh
verdelta doctor                                    # checks: Linux, strace, VM, network isolation
verdelta diff requests 2.31.0 2.32.3 --decoys --json report.json --markdown report.md
```

The real input of an update is usually a dependency file, not a package name.
`check` takes the file before and after (requirements.txt, uv.lock, poetry.lock,
pdm.lock, pylock.toml, Pipfile.lock), finds every changed pin, direct or transitive,
traces old and new of each, and rolls everything up into one report. Versions already
traced into `--out` are reused, so a lock file with ten changed pins is traced once, not
on every run:

```sh
verdelta check requirements.old.txt requirements.txt --decoys --markdown check.md --fail-on high
```

Analysis is a pure function of the saved traces, so it runs anywhere, including back on
the host:

```sh
verdelta analyze verdelta-out/requests-2.31.0 verdelta-out/requests-2.32.3
verdelta check old.lock new.lock --analyze-only  # only traces already in --out
verdelta scan verdelta-out/requests-2.32.3        # judge one version alone (baseline)
verdelta static old.whl new.tar.gz                # metadata/setup.py diff, nothing executed
verdelta rules list | show VD-CRED-002 | test     # the rule set
verdelta eval examples/synthetic/manifest.toml -o eval-out --analyze-only   # metrics
```

Exit codes: `0` analysis completed · `2` bad input · `3` analysis failed ·
`4` a finding reached `--fail-on <severity>` (for CI gates).

## What it records

| Phase | Network | What runs |
|---|---|---|
| download | on | `pip download` (sdist metadata build code may run here) |
| install | **blocked** | `pip install --no-index` from the downloaded wheelhouse |
| import | **blocked** | `import` of every top-level module of the package |

Each version runs `--runs` times (default 3) from a clean venv and a fake HOME.
Behavior seen in every run is **stable**; behavior seen in only some runs is flagged
**unstable**. `--decoys` plants obviously fake credentials (AWS, SSH, PyPI, git,
Docker, kube, .env) in the sandbox HOME, so secret-hunting code reveals itself.

## Detection rules

48 built-in rules in 8 categories (credential access, network, execution, persistence,
filesystem, tampering, reconnaissance, evasion), plus 11 static signals. Each rule is a
declarative TOML file with an ID, a rationale, known false positives, ATT&CK references
and self-test examples. See [docs/rule-standard.md](docs/rule-standard.md) to read or
write rules, and use `--rules-dir` to add your own.

## Evaluation

`verdelta eval MANIFEST` measures detection and false-alarm rates on a labelled set of
updates, comparing the diff method against a single-version baseline that uses the same
rules. A harmless synthetic suite (11 attack-shaped and 6 ordinary updates) is in
[examples/synthetic](examples/synthetic). See [docs/evaluation.md](docs/evaluation.md)
for the method and its rules (held-out data, spot-checked labels, explained failures).

## Development

```sh
uv sync                  # or: python -m venv .venv && pip install -e . pytest ruff
uv run pytest            # all tests run on macOS/Linux, no VM needed
uv run ruff check . && uv run ruff format --check .
uv run verdelta rules test
```

Architecture: [docs/architecture.md](docs/architecture.md). Harmless demo packages for a
real end-to-end run are in [examples/demo-packages](examples/demo-packages).

Work follows issues, feature branches, and pull requests into `main`.
Commit messages use Conventional Commits, for example `feat(trace): add strace parser`.

## Limits

These are documented on purpose (SRS NFR-09):

- Only install and import are exercised. Code that runs later (when a function is
  called, on a timer, or on a date) is not observed.
- A package can detect the sandbox or the tracer and stay quiet. The VD-EVADE rules
  flag the common checks, but absence of findings is not proof of safety.
- The network is blocked, so second-stage behavior that depends on a server reply is
  not seen.
- Attribution by import order is a heuristic and is labelled low confidence.

## License

MIT

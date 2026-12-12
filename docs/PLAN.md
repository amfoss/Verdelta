# Verdelta — Build Plan (draft for discussion)

> Status: DRAFT written with AI assistance for discussion. Rework this in your own
> words before submitting it anywhere as your roadmap — the thinking you add while
> rewriting is the point.

**Motto:** See what changed in a Python package update, and why, before you trust it.

**One-line scope:** run two versions of a PyPI package (install + import) in a
disposable Linux VM, record file / network / process behavior, diff the two runs,
attribute each change to the dependency that caused it, and present behavioural
evidence for every finding.

---

## 0a. Differentiation — how Verdelta differs from existing tools

What each existing tool does:

| Tool | Approach | What it gives you |
|---|---|---|
| PipCanary | Dynamic (strace + bubblewrap) | File accesses of *one* install, names the top-level package. Per docs: no network/process signals, no version comparison. **Unverified — gate task 0.3** |
| GuardDog | Static rules + metadata heuristics | "This code *looks* suspicious" — source patterns, typosquat checks. Evadable by obfuscation |
| OpenSSF Package Analysis | Dynamic sandbox | Files, hosts, commands of one version — registry-scale infrastructure, not a tool a developer runs on their own update |
| Froh et al. 2023 / RogueOne 2024 | Static / data-flow version comparison | Compare two versions, but on *code*, not observed runtime behavior |

Verdelta's four differences, in order of defensibility:

1. **The diff is the product.** No tool dynamically compares old vs new behavior.
   Others answer "is this package bad?"; Verdelta answers "what *changed* in this
   update?" — which also kills the base-rate problem ("opens 400 files" is
   useless; "update added 2 network connections" is a signal).
2. **Dependency attribution.** Each changed behavior is traced to the package in
   the dependency tree that caused it — real attacks arrive through transitive
   deps the developer never chose. No tool above does this.
3. **Behavioural evidence, not verdicts.** Every finding carries the raw observed
   events behind it. Observations don't false-positive the way judgments do.
4. **Developer-side, not registry-side.** Run by the developer on their own
   `requirements.txt` bump, not by the registry on everything.

Known vulnerable spots (expect these questions):

- #1 collapses if PipCanary already diffs versions → that is exactly what gate
  task 0.3 verifies, in writing, before the idea locks.
- #4 alone is weak; it only holds combined with #1 and #2.
- Static tools do diff versions — counter: static diffing cannot see what
  obfuscated or downloaded-at-install-time code actually does; Verdelta observes
  execution.

One-sentence version: *existing tools scan one version and guess; Verdelta runs
both versions and shows the behavioral delta, who in the dependency tree caused
it, with syscall-level evidence attached.*

---

## 0. Ground rules (hold for all 8 weeks)

1. **Snapshot discipline.** Every traced run starts from the `clean-base` VM
   snapshot and the VM is restored after. No exceptions — repeatability is the
   product.
2. **Malicious samples never touch the Mac.** They are downloaded inside the VM,
   with the VM's network disabled during execution runs. Samples are never
   committed to git (`samples/` is gitignored).
3. **Club workflow on everything:** issue first → feature branch → PR with
   template → CI green → merge. One issue per task below.
4. **Honest claims only.** Anything not yet measured is written as "proposed" or
   "unverified" (same convention as the SRS).
5. **Build vertical, not horizontal.** Each week ends with something that runs
   end-to-end, however small. No week ends with "half of a big component".

---

## 1. Phase map

| Phase | Weeks | Outcome |
|---|---|---|
| P0 Gate | now | VM up, PipCanary tested, gap confirmed, repo migrated |
| P1 Trace | 1–2 | Reliable, clean traces of a single package version |
| P2 Diff | 3–4 | Two-version comparison with noise under control |
| P3 Explain | 5–6 | Dependency attribution + behavioural evidence report |
| P4 Prove | 7–8 | Evaluation on real samples, polish, demo, write-up |

Milestones:
- **M1 (end W2):** `verdelta trace requests==2.31.0` produces a normalized event
  list, stable across repeat runs.
- **M2 (end W4):** `verdelta diff pkg==A pkg==B` prints the behavioral changes
  between two versions.
- **M3 (end W6):** the diff names the responsible dependency per change and emits
  a human-readable evidence report.
- **M4 (end W8):** measured detection / false-alarm numbers on a labeled sample
  set; README, demo, and write-up done.

---

## 2. Phase 0 — the gate (this week, before week 1 starts)

| # | Task | Done when |
|---|---|---|
| 0.1 | Ubuntu 24.04 ARM64 VM in UTM, tools installed (strace, python3-venv, git, bubblewrap), `clean-base` snapshot taken | snapshot exists and restores |
| 0.2 | First strace session: trace `python3 -c "import json"` and `pip install requests` in a venv; read the output | you can explain `openat`, `connect`, `execve`, and `-f` to the mentor |
| 0.3 | **PipCanary hands-on test** — answer in writing: network capture? process capture? two-version compare? dependency attribution? evidence format? | answers recorded in `docs/gap-verification.md`; SRS §8 updated |
| 0.4 | Repo migration: clone `amfoss/Verdelta`, open an issue "import project scaffold", move scaffold over on a branch, PR, merge | scaffold lives in the org repo; local folder retired |
| 0.5 | Decision point with mentor: gap confirmed → idea locks; else adjust differentiators | mentor ping sent |

**Deliberate order:** 0.3 before heavy building. If PipCanary surprises us, we
change course this week, not in week 5.

---

## 3. Weekly plan

### Week 1 — single-run tracer (vertical slice #1)
- **Build:** a Python CLI (`verdelta trace <pkg>==<ver>`) that, inside the VM:
  creates a venv → runs `pip install` and `python -c "import <pkg>"` under
  `strace -f` → saves the raw trace → parses it into structured events
  (file open/write, network connect, process exec) as JSON.
- **Learn:** strace flags (`-f -e trace=%file,%network,%process`), syscall
  basics, Python `subprocess`, writing a line parser.
- **Deliverable:** PR with the tracer + 3 committed example traces (benign pkgs).
- **Done when:** one command produces `events.json` for any package name.

### Week 2 — normalization & repeatability
- **Build:** the noise layer: canonicalize paths (venv prefixes, /tmp names,
  PID-dependent paths), drop interpreter-startup noise against a baseline
  ("empty venv" trace), dedupe repeats. Run the same package 5× and measure
  how identical the normalized outputs are.
- **Learn:** why traces differ run-to-run (ASLR, tmp names, caches, timing),
  baseline subtraction as a technique.
- **Deliverable:** PR + a short `docs/normalization.md` note with the measured
  repeatability number (this replaces the SRS's proposed 95% with a real figure).
- **Done when:** repeat-run diff of the same version is (near) empty. **= M1**

### Week 3 — the diff engine
- **Build:** `verdelta diff pkg==old pkg==new`: run both versions from clean
  snapshots, align the two normalized event sets, output added / removed /
  changed events grouped by type (files, network, processes).
- **Learn:** set/sequence diffing choices, how to present "changed" vs "new",
  designing the diff JSON schema.
- **Deliverable:** PR + example diff of a real benign update (e.g. two requests
  versions) committed as a fixture.
- **Done when:** a benign patch release produces a small, readable diff.

### Week 4 — hardening the diff on real packages
- **Build:** run the diff on ~10 diverse real packages (pure-Python, with
  C extensions, with many dependencies). Fix everything that breaks: sdist vs
  wheel differences, build-time compiler noise, large dependency trees, timeouts.
- **Learn:** sdist vs wheel in practice, `setup.py` vs pyproject builds, where
  install-time code execution actually happens.
- **Deliverable:** PR(s) + a table in docs of the 10 packages and diff sizes.
- **Done when:** diff completes on all 10 without manual help. **= M2**

### Week 5 — dependency attribution
- **Build:** the "who caused this" layer: map each event to the package that
  caused it, via (a) file paths under `site-packages/<dist>`, and (b) process
  ancestry from strace fork/exec tracking. Mark events traceable to a
  *transitive* dependency explicitly — this is the headline differentiator.
- **Learn:** pip's resolver output (`pip install --report`), importlib.metadata,
  building a process tree from clone/fork/execve events.
- **Deliverable:** PR; diff output now carries `caused_by: <dist>` per event.
- **Done when:** a package whose *dependency* changed shows the dependency's
  name, not the top-level package's.

### Week 6 — behavioural evidence report
- **Build:** the human-facing output: group changes into findings ("new network
  host contacted", "writes outside venv", "new process spawned"), each with the
  raw evidence lines behind it (the mentor's "behavioural evidence"), severity
  tags that are *observations not verdicts*, exported as terminal output +
  markdown report.
- **Learn:** separating fact from judgment in security UX; a look at how
  GuardDog / osv tools present findings.
- **Deliverable:** PR + one full sample report committed in docs. **= M3**
- **Done when:** a non-user (clubmate) can read a report and say what changed.

### Week 7 — evaluation
- **Build:** the experiment from SRS §EV: a labeled set (target: ≥20 known
  malicious PyPI samples from public datasets + ≥100 benign updates), a harness
  that runs verdelta over all pairs (network OFF during execution), and a
  results table: detection rate, false-alarm rate, runtime per package.
- **Learn:** the public malware datasets (Backstabber's-Knife-Collection-style
  sets, OSV/PyPI advisories), basic evaluation hygiene (no tuning on the test
  set).
- **Deliverable:** `docs/evaluation.md` with real numbers + fixes PRs.
- **Done when:** numbers exist, whatever they are. Honest mediocre numbers beat
  vague claims.

### Week 8 — polish, demo, ship
- **Build:** README with quickstart + architecture sketch, demo (asciinema or
  short video) of catching one real malicious update, code cleanup, issue
  backlog triage, tag `v0.1.0`.
- **Write:** the project write-up / blog post (feeds Anveshan evaluation, the
  FOSS United grant pitch, and the GSoC proposal in Feb). **= M4**
- **Stretch (only if ahead):** `verdelta watch requirements.txt` mode, or JSON
  output for CI use.

---

## 4. Risks and pre-agreed responses

| Risk | Response (decided now, not under pressure) |
|---|---|
| PipCanary already does version diffing | Shift differentiators to attribution + evidence + network/process; discuss with mentor same day |
| Normalization never gets clean enough | Narrow scope to file+process events first; network via separate capture; accept a documented noise floor |
| Malicious datasets hard to obtain | Fall back to synthetic "trojanized" packages we build ourselves (clearly labeled as synthetic in evaluation) |
| Weeks slip (exams, club work) | Milestones M1–M3 are the priority order; W4 and W8-stretch are the sacrificial buffers |
| VM too slow / disk pressure on 16 GB Mac | Server install, 4 GB RAM cap, prune snapshots, traces stay gitignored |

## 5. Working rhythm

- **Default session:** 2 hrs — 20 min learning (checklist topic tied to the
  week), 80 min building, 20 min notes + issue/PR updates.
- **Weekly:** short progress message to mentor (what shipped, what's stuck,
  next week's goal) — every week, asked or not.
- **With AI (me):** explain concepts, review your reasoning, debug errors with
  you, quiz you on the week's learning. Not writing the project code.

## 6. Open questions to confirm before this plan is final

1. Does the 8-week clock start at week 1 (after the P0 gate) or has it already
   started per the club's timeline?
2. Solo or duo? (Groups cap at two — affects week scoping.)
3. Evaluation target sizes (20/100) — confirm with mentor or shrink honestly.
4. Where does the weekly roadmap the club requires live — this file, or a
   shorter version of it written by you?

## 7. Phase 5 — integration: from CLI to final tool (after the core is validated on real traces)

The diff engine answers "what changed in this package?". A tool people adopt answers
it at the moment an update actually arrives: a Dependabot/Renovate PR or a lock-file
edit. Phase 5 builds that path.

| PR | Branch | Adds | Status |
|---|---|---|---|
| 10 | `feat/lockfile-check` | `verdelta check OLD NEW`: reads requirements.txt / uv.lock / poetry.lock / pdm.lock / pylock.toml / Pipfile.lock, finds every changed pin (transitive included), traces old+new of each, one rolled-up report; traces already in `--out` are reused (the cache) | built, 8 tests, not yet run on Linux |
| 11 | `feat/github-action` | `action.yml` at repo root: runs `check` on the PR's lock-file change on a disposable GitHub runner, posts the Markdown report as a PR comment, fails the check at `--fail-on` | planned |
| 12 | `feat/sarif-output` | SARIF export so findings appear in GitHub's Security tab | planned (stretch) |
| 13 | `chore/pypi-release` | release workflow publishing to PyPI; `pip install verdelta` | planned (stretch) |

Order of work stays: validate the core on real traces first (Phase B of the status
plan), then PR 10 and 11. An Action built on an untested parser fails in public.
Malicious samples are never run on GitHub runners; they stay in the isolated VM.

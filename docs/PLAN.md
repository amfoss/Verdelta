# Verdelta — Build Plan 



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

---

## 0. Ground rules (hold for all 8 weeks)

1. **Snapshot discipline.** Every traced run starts from the `clean-base` VM
   snapshot and the VM is restored after. No exceptions — repeatability is the
   product.
2. **Malicious samples never touch the Mac.** They are downloaded inside the VM,
   with the VM's network disabled during execution runs. Samples are never
   committed to git (`samples/` is gitignored).

---

## 1. Phase map

| Phase | Weeks | Outcome |
|---|---|---|
|  Gate | now | VM up, PipCanary tested, gap confirmed, repo migrated |
|  Trace | 1–2 | Reliable, clean traces of a single package version |
| Diff | 3–4 | Two-version comparison with noise under control |
|  Explain | 5–6 | Dependency attribution + behavioural evidence report |
|  Prove | 7–8 | Evaluation on real samples, polish, demo, write-up |

Milestones:
- **M1 (end W2):** `verdelta trace requests==2.31.0` produces a normalized event
  list, stable across repeat runs.
- **M2 (end W4):** `verdelta diff pkg==A pkg==B` prints the behavioral changes
  between two versions.
- **M3 (end W6):** the diff names the responsible dependency per change and emits
  a human-readable evidence report.
- **M4 (end W8):** measured detection / false-alarm numbers on a labeled sample
  set; README, demo, and write-up done.


## 2. Risks and pre-agreed responses

| Risk | Response (decided now, not under pressure) |
|---|---|
| PipCanary already does version diffing | Shift differentiators to attribution + evidence + network/process; |
| Normalization never gets clean enough | Narrow scope to file+process events first; network via separate capture; accept a documented noise floor |
| Malicious datasets hard to obtain | Fall back to synthetic "trojanized" packages we build ourselves (clearly labeled as synthetic in evaluation) |

## 3.  integration: from CLI to final tool (after the core is validated on real traces)

| PR | Branch | Adds | Status |
|---|---|---|---|
| 10 | `feat/lockfile-check` | `verdelta check OLD NEW`: reads requirements.txt / uv.lock / poetry.lock / pdm.lock / pylock.toml / Pipfile.lock, finds every changed pin (transitive included), traces old+new of each, one rolled-up report; traces already in `--out` are reused (the cache) | built, 8 tests, not yet run on Linux |
| 11 | `feat/github-action` | `action.yml` at repo root: runs `check` on the PR's lock-file change on a disposable GitHub runner, posts the Markdown report as a PR comment, fails the check at `--fail-on` | planned |
| 12 | `feat/sarif-output` | SARIF export so findings appear in GitHub's Security tab | planned (stretch) |
| 13 | `chore/pypi-release` | release workflow publishing to PyPI; `pip install verdelta` | planned (stretch) |

Order of work stays: validate the core on real traces first (Phase B of the status
plan), then PR 10 and 11. An Action built on an untested parser fails in public.
Malicious samples are never run on GitHub runners; they stay in the isolated VM.


## 4.Reliability
Observed behaviour -- Possible interpretation
Read /etc/hostname -- Usually normal
Read /home/user/.aws/credentials	-- Potential credential theft
Connect to an HTTPS server	-- Could be normal or malicious
Execute /bin/sh	-- Could be normal or malicious
Read SSH private keys	-- High-risk behaviour
Write into a startup directory	-- Potential persistence mechanism

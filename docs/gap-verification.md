# Gap verification — by source-code reading

Date: 2026-12-05. Method: cloned and read the sources (shallow clones in
`~/Downloads/research/`). Hands-on VM run still pending; this is code-level
evidence, which is stronger than docs but weaker than execution.

- PipCanary @ github.com/sebastian-kuebeck/pipcanary (2,032 lines of Python)
- OpenSSF package-analysis @ github.com/ossf/package-analysis (Go)

## The five gate questions, answered from source

### 1. Does PipCanary capture network activity? — NO
`src/pipcanary/sbpip_scan.sh` invokes `strace -f -e trace=file` — the
`trace=file` filter captures *file syscalls only*; `connect()` is never traced.
There is no `connect`/`AF_INET`/`socket` handling anywhere in `src/` (grep: zero
hits).

### 2. Does it capture process activity? — NO
`strace_scanner.py` lists `execve` in `STRACE_PREFIXES` — a list of line
prefixes to *ignore* as noise (lines 163–184). Process creation is discarded,
not modeled.

### 3. Does it compare two versions? — NO
Zero hits for diff/compare/previous-version logic in `src/`. The model is:
scan one install, match against rules. `package_auditor.py`'s version logic is
about *upload-time cool-down* and known-CVE lookups, not behavior comparison.

### 4. Does it attribute behavior to a dependency? — PARTIALLY (install-time only)
The one clever trick in the codebase (`strace_scanner.py:193`): it watches for
`mkdir(".../site-packages/<name>", 0777)` lines to learn which package pip is
installing *right now*, and attributes subsequent findings to that package
(`identify_resource` → `self.resource`). Limits of this approach:
- works only during `pip install` (nothing imports the package afterwards —
  import-time behavior is never attributed, or even observed per-package);
- it is *timing-based*: pip installing in a different order, or future parallel
  installs, mis-attribute;
- a malicious package acting *before* its own mkdir (e.g. in a build hook) gets
  attributed to the previous package.

### 5. What is the evidence/output format? — prose warnings, no raw evidence
`Finding` (strace_scanner.py:80) carries package, indication, description,
explanation — human text. The matching strace line itself is not kept, so a
user cannot audit *why* a finding fired. (Their TODO.md: "Generate json report"
is still open.)

### Bonus: detection model = fixed blocklist
`RULE_SET` (strace_scanner.py:8–77) is ~20 hardcoded sensitive paths (.ssh,
.aws, .npmrc, /proc/1/*). Anything not on the list is invisible — e.g. writing
a cron job, touching ~/.bashrc, or reading browser profiles would pass silently.

## OpenSSF package-analysis (for contrast)
`internal/strace/strace.go` parses files, sockets AND commands — so network
tracing via strace is proven viable at scale. But results are aggregated
*sets* per run (maps keyed by address/command — `recordSocket`, line 178): no
ordering, no process ancestry, single-version profiles, registry-side. No
version diffing.

## Verdict
All four Verdelta differentiators hold at the source level:
version-to-version behavioral diff (absent in both), unified
file+network+process event model (PipCanary: files only), robust dependency
attribution (PipCanary's is timing-based and install-only), raw-line
behavioural evidence (PipCanary discards the line).

## What we take from their code (credit where due)
1. **PipCanary's mkdir-in-site-packages trick** — adopt as one attribution
   signal among three (+ path ownership, + process ancestry), not the only one.
2. **PipCanary's `evilpack`** — a benign-looking test package that simulates
   exfiltration; copy the pattern for our week-7 synthetic eval samples.
3. **package-analysis proves strace can capture sockets** — our single-tracer
   design (one strace, all three event kinds) is viable; keep their
   packet-capture idea as a fallback if strace network parsing gets ugly.
4. **Blocklists age badly** — verdelta's diff-first design needs no list to
   *detect* change; keep sensitive-path annotations only as severity hints on
   top of the diff.

## Still pending
- Hands-on PipCanary run in the VM (confirms the reading; may surface
  undocumented behavior).
- SRS §2/§8 update with these citations.

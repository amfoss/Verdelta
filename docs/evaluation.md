# Evaluation method (SRS §EV)

`verdelta eval` runs verdelta over a labelled list of package updates. For each update
it answers one question: *would verdelta have flagged it?* It answers it with two
methods, so the value of comparing two versions can be measured rather than assumed:

| Method | An update is flagged when… |
|---|---|
| **diff** (verdelta) | a behavior **added** by the new version reaches the severity threshold |
| **scan** (baseline, EV-02) | **any** behavior of the new version reaches it, judged alone with the same rules |

Both methods use the same traces and the same rules, so any difference in results
comes from the comparison itself.

## Metrics

For each method and threshold (low, medium, high, critical):

- **detection rate** = harmful updates flagged / harmful updates
- **false-alarm rate** = ordinary updates flagged / ordinary updates
- **precision** = flagged updates that were harmful / flagged updates

The default reporting threshold is `high`. The full table for every threshold is
always included, so the trade-off is visible rather than tuned away.

Also reported:

- **failure cases** (EV-04): every miss, false alarm and error, each needing a
  written explanation
- **rule firing**: how often each rule fired on harmful vs ordinary updates, which is
  the input for tuning (see below)
- **runtime**: tracing seconds per pair (NFR-05)

## Running it

```sh
# in the VM: traces whatever is missing, then evaluates
verdelta eval examples/synthetic/manifest.toml -o eval-out --decoys --runs 3 \
    --results eval-results.json --report docs/results/synthetic-v1.md

# anywhere: evaluate traces you already have, never running package code
verdelta eval examples/synthetic/manifest.toml -o eval-out --analyze-only
```

Traces are reused. A pair whose version directories already exist in `-o` is not
traced again, so an interrupted run resumes where it stopped.

## Manifests

```toml
[dataset]
name = "starter"
description = "What this set is and where the labels come from."

[[pair]]
name = "requests"
old = "2.31.0"
new = "2.32.3"
label = "benign"                    # malicious | benign
source = "popular package, no advisory as of <date>"   # where the label comes from
# find_links = ["samples/"]         # local artifacts (relative to the manifest)
# offline = true                    # package + deps only from find_links
# old_name = "requests"             # compare a typosquat against what it imitates
```

## Datasets

| Set | File | Status |
|---|---|---|
| synthetic-v1 | `examples/synthetic/manifest.toml` | 11 harmful-shaped + 6 ordinary updates, harmless by construction. Build with `python3 examples/synthetic/build.py`. **Results must be labelled synthetic.** |
| benign-starter | `eval/benign-starter.toml` | 16 real updates of popular packages. All 32 releases were confirmed on PyPI on 2026-12-06 (none yanked), and OSV lists no malicious-package advisory for any of them. Labels are not yet spot-checked by reading source (EV-05). |
| real malicious | *not included* | to be assembled in the VM from public datasets (for example the Backstabber's Knife Collection or the DataDog malicious-software-packages dataset), after the mentor confirms handling rules (SRS §10). Samples never leave the VM or enter git (`samples/` is gitignored). |

Many real malicious packages exist in only one version (typosquats). Compare them
against the package they imitate with `old_name`. In that case the "diff" answers
*what does this package do that the real one does not?*

## Rules of the method

1. **No tuning on the reported set.** Split every dataset before looking at results:
   a *development* part for rule tuning and a *held-out* part that is evaluated once.
   Report numbers from the held-out part only.
2. **Spot-check labels** (EV-05). For a random 10% of real samples, confirm the label
   by reading the package source in the VM, and record how in the results file.
3. **Every failure gets an explanation.** The generated report has a TODO per miss
   and per false alarm. Fill them in after reading that pair's report.
4. **Keep synthetic and real numbers separate.** Synthetic samples show that the
   pipeline works end to end. They do not show real-world detection rates.
5. **Write "proposed" until measured.** The 95% repeatability (NFR-04) and the
   10-minute runtime (NFR-05) targets stay "proposed" until these runs replace them.

## Expected outcome on synthetic-v1

These are design expectations, not results:

- **Caught by diff at `high`:** cred-import, pth-hook, c2-connect, dropper,
  persistence, env-dump, curl-pipe and transitive. install-hook should be caught
  through its static cmdclass signal and the shell exec at install.
- **Only medium:** dns-beacon fires NET-003, which is medium by design because `.invalid`
  hosts match no exfiltration-domain rule.
- **Likely missed:** sandbox-aware goes dormant inside a VM. This is the honest
  limitation the evasion rules exist to surface (VD-EVADE-001, medium).
- **Medium false alarm (not at `high`):** benign-config (FS-001) and benign-sdist
  (STATIC-009).
- **Silent:** benign-refactor, benign-newdep, benign-cache and benign-platform, apart from
  low-severity noise such as RECON-001.

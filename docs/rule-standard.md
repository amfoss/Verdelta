# Verdelta rule standard (v1)

Verdelta's detection logic is a set of **declarative rules**. Each rule is one TOML
file, has a stable ID, says exactly which observed behaviors it matches, explains why
they matter, and carries its own test examples. Rules never contain code.

Built-in rules live in `src/verdelta/rules/builtin/`. Add your own with
`--rules-dir DIR`. The format is identical for both.

```sh
verdelta rules list              # all rules
verdelta rules show VD-PERS-004  # one rule in full
verdelta rules test              # run every rule's examples (CI runs this)
```

## 1. What a rule matches: normalized behaviors

Rules never see raw strace lines. They see **behaviors**, which have four fields:

| Field | Meaning | Example |
|---|---|---|
| `kind` | what happened (table below) | `file_open` |
| `phase` | `download`, `install` or `import` | `import` |
| `target` | normalized path, endpoint, hostname or program | `$HOME/.aws/credentials` |
| `detail` | normalized argv, for `exec` only | `curl -s http://203.0.113.7/p` |

### Event kinds

| Kind | Source syscalls | Target form |
|---|---|---|
| `file_open` | successful open/openat for reading | path |
| `dir_list` | open of a directory (O_DIRECTORY), e.g. `os.listdir` | path |
| `probe` | stat/access family, and opens that failed | path |
| `file_write` | open with write/create/truncate/append flags, symlink, link, truncate | path |
| `file_rename` | rename/renameat2 (target = new name) | path |
| `file_delete` | unlink/unlinkat/rmdir | path |
| `file_chmod` | chmod/fchmodat | path |
| `dir_create` | mkdir/mkdirat | path |
| `connect` | connect(), kept even when it fails | `1.2.3.4:443`, `[2001:db8::1]:443`, `unix:/path` |
| `bind` | bind() to a non-zero port | `0.0.0.0:4444` |
| `dns` | hostname decoded from a DNS query packet | `evil.example.com` |
| `exec` | successful execve/execveat | program path, argv in `detail` |

### Path placeholders

Normalization replaces each run's own directories with stable tokens. Rules must use
these tokens:

| Token | Meaning |
|---|---|
| `$SITE` | site-packages of the analysed venv |
| `$VENV` | the venv |
| `$HOME` | the sandbox home. The real home of the analysing user is mapped here too |
| `$TMP` | the sandbox TMPDIR |
| `$WORK` | the run directory |
| `$WHEELHOUSE` | downloaded artifacts |
| `$HOSTENV` | the interpreter running verdelta (download phase only) |

Random names are masked: `tmp*`, `pip-install-*`, `<name>_*` (pip build dirs),
`/proc/<pid>`, `<ver>` (versions in file names), `<hex>`.

During the install phase, pip's writes inside `$SITE` are collapsed to one behavior
per top-level entry (`$SITE/requests/**`). Files placed directly in `$SITE`, such as
`*.pth`, keep their full name.

## 2. File format

```toml
id = "VD-CRED-002"                  # required, unique, VD-<CATEGORY>-<NNN>
name = "cloud-credential-access"    # required, unique, kebab-case
title = "Accesses cloud provider credentials"   # required, one line, shown in reports
category = "credential-access"      # required, see list below
severity = "high"                   # required: info | low | medium | high | critical
description = "What the rule observes, in plain words."      # required
rationale = "Why this matters. Printed as the 'assessed' line."  # required
false_positives = "Known benign causes."                    # recommended
references = ["https://attack.mitre.org/techniques/T1552/001/"]  # recommended

[match]                             # required
kinds = ["file_open", "dir_list", "probe"]   # required: at least one kind
targets = ["$HOME/.aws/*"]

[[examples]]                        # required: at least one expect = true
behavior = "file_open import $HOME/.aws/credentials"
expect = true

[[examples]]                        # strongly recommended: a near-miss
behavior = "file_open import $HOME/.awsome"
expect = false
```

Unknown keys are an error. A typo in a rule fails loudly instead of silently
matching nothing.

### Categories

`credential-access` · `network` · `execution` · `persistence` · `filesystem` ·
`tampering` · `reconnaissance` · `evasion`

ID prefixes used by the built-in rules: `CRED`, `NET`, `EXEC`, `PERS`, `FS`, `TAMP`,
`RECON`, `EVADE`. Static signals use `VD-STATIC-*` and are produced in code from
artifact metadata, not by rule files. Custom rules should use their own prefix, for
example `VD-CORP-001`, so they never collide with future built-in rules.

## 3. Match semantics

All conditions in `[match]` must hold (AND). Inside one list any value may match (OR).

| Key | Type | Holds when |
|---|---|---|
| `kinds` | list | the behavior's kind is listed |
| `phases` | list | the phase is listed (omit = any phase) |
| `targets` | globs | the target matches any glob (`fnmatch`; `*` also crosses `/`) |
| `targets_regex` | regexes | any regex is found in the target |
| `exclude_targets` | globs | the target matches **none** of them |
| `exclude_targets_regex` | regexes | no regex is found in the target |
| `programs` | globs | the basename of the target matches (use with `exec`) |
| `argv_regex` | regexes | any regex is found in `detail` |
| `exclude_argv_regex` | regexes | no regex is found in `detail` |
| `ports` | ints | the endpoint's port is listed |
| `exclude_ports` | ints | the endpoint's port is not listed |
| `exclude_cidrs` | CIDRs | the endpoint's IP is in none of them |
| `only_ip` | bool | the target is an IP endpoint (not a unix socket) |

Regexes use Python syntax. In TOML, write them as `'single-quoted'` literal strings
so backslashes need no escaping.

Example format: `"<kind> <phase> <target>"`, optionally followed by `" | <detail>"`.

## 4. How rules turn into findings

- **diff mode** (`verdelta diff` / `analyze`): rules are evaluated only on behaviors
  **added** in the new version. Behavior present in both versions is never a finding,
  however suspicious it looks.
- **scan mode** (`verdelta scan`): rules are evaluated on every behavior of one
  version. This is the single-version baseline used in the evaluation (SRS EV-02).
- One behavior can match several rules. The finding is filed under the most severe
  rule; on a tie, the more specific rule wins. The others are listed as "also".
- The report separates **observed** facts (behavior, phase, runs seen, evidence lines,
  attribution) from the **assessed** judgment (severity and rationale).

## 5. Severity guide

| Severity | Use for | Examples |
|---|---|---|
| critical | the behavior is close to proof of compromise | metadata-service credential theft, reverse shell, authorized_keys write |
| high | there is rarely a benign reason for it during install/import | reading cloud or SSH credentials, .pth hooks, curl/wget, persistence |
| medium | it is suspicious and has known benign causes | any outbound connection, DNS lookup, shell spawn |
| low | worth showing, weak alone | launching a program, reading /etc/passwd |
| info | context only | — |

Severity describes the behavior in isolation. Context such as stability across runs,
attribution confidence and decoy hits is shown next to it, not folded into it.

## 6. Review checklist for a new rule

1. Does the rule describe an **observable behavior**? No guesses about intent in `[match]`.
2. Does `rationale` say why a user should care, in one or two sentences?
3. Is there at least one `expect = false` near-miss example?
4. Are known benign causes written in `false_positives`?
5. Does `verdelta rules test` pass?
6. Is the rule linked to ATT&CK or another public reference where one exists?

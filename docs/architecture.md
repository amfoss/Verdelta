# Architecture

Verdelta is built in layers. Each layer is one module with one job, and each layer
only consumes the output of the layer below it. Every layer can be tested on its own
with fixtures, so everything except `tracer.py` runs on any OS.

```
 VM only                         │ anywhere (pure functions of files on disk)
─────────────────────────────────┼──────────────────────────────────────────────────
 sandbox.py   safety checks,     │ parser.py       strace text -> Events
              decoy HOME         │ inventory.py    which dist owns which file; dep graph
 tracer.py    download/install/  │ attribution.py  Event -> "caused by" (method, confidence)
              import under       │ normalize.py    Event -> Behavior (+ noise dropped, counted)
              strace -> run dirs │ analysis.py     runs -> profile -> diff -> changes -> findings
 pypi.py      release exists?    │ rules/          declarative TOML rules + engine
                                 │ static.py       wheel/sdist metadata, setup.py patterns
                                 │ report.py       text / Markdown / JSON
                                 │ evaluation.py   labelled sets -> metrics
                                 │ cli.py          commands
```

## Data model (`events.py`)

- **Event**: one raw observation, such as `openat` of `/w/run-2/home/.aws/credentials`
  by pid 4021 at a given time. It keeps the original strace line as **evidence**.
- **Behavior**: the normalized, comparable form, for example
  `(file_open, import, $HOME/.aws/credentials)`. Diffing compares sets of behaviors.

## Phases (`tracer.py`)

| Phase | Network | What runs | Why separate |
|---|---|---|---|
| download | on | `pip download` (sdist metadata build code may run) | fetch everything once, so later phases can be offline |
| install | **off** | `pip install --no-index` from the wheelhouse | any network attempt here comes from package code (FR-03) |
| import | **off** | import every top-level module of the package | import-time payloads are the most common attack |

Each version gets one download and N clean runs. Every run has a fresh venv, a fresh
fake HOME and a fresh TMPDIR, and only a minimal environment is passed in. Behaviors
seen in all runs are **stable**; behaviors seen in some runs are **unstable** and are
marked as such in the report.

Network isolation uses an unprivileged network namespace (`unshare --user --net`).
Inside it, `connect()` fails with ENETUNREACH, but the attempt and any DNS query
bytes are still recorded by strace.

## Attribution (`attribution.py`)

| Method | Confidence | Evidence used |
|---|---|---|
| path | high | the file belongs to dist X according to RECORD, or the exec is X's console script |
| build-dir | high | the process (or an ancestor) ran in pip's build dir for X |
| process | inherited | the process was spawned by an attributed process |
| import-order | low | import phase: the last module file this pid opened belonged to X |
| installer | medium | download/install activity of pip itself |

The dependency chain shown in reports is the shortest path from the analysed package
to the responsible dist in the installed requirement graph.

## Noise control (`normalize.py`)

Dropped and counted by reason (see `noise_dropped` in the JSON report):
`runtime-read` (stdlib, shared libraries, locale, resolver config, the venv's own
files), `bytecode-cache`, `pip-scratch` (pip's temp dirs), `verdelta-command` (the
command verdelta launched), `installer-network` (pip talking to the index in the
download phase), `dns-resolver` (connect to local resolver; the hostname is kept as a
`dns` behavior), `local-ipc`, `internal` (spawn/chdir, used only for attribution).

## On-disk layout

```
out/<name>-<version>/
  version.json  download.strace  wheelhouse/
  run-1/  meta.json  inventory.json  install.strace  import.strace
  run-2/  ...
```

Reports are reproducible from this directory alone: `verdelta analyze OLD NEW`.

## Extension points

- New detection logic: add a TOML rule (see [rule-standard.md](rule-standard.md)).
- New syscall: add it to `parser.py` with a kind from `events.py` and a test line.
- New noise source: add a prefix or reason in `normalize.py`, and measure the change
  with `noise_dropped`.

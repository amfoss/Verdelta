"""Normalization: turn raw, run-specific events into comparable Behaviors.

Two runs of the *same* package never produce byte-identical traces: process
ids, temporary directory names, the sandbox's own paths and pip's random build
directories all change. This module removes that noise in three steps:

1. **Path substitution** -- the run's own directories become stable tokens::

       /work/demo-1.0/run-2/venv/lib/python3.12/site-packages/x.py -> $SITE/x.py
       /work/demo-1.0/run-2/home/.aws/credentials                 -> $HOME/.aws/credentials

2. **Randomness masking** -- tempfile names, pip build dirs, /proc/<pid>,
   hashes and version numbers in file names become placeholders.

3. **Noise filtering** -- events that say nothing about the package are
   dropped and *counted* (by reason), so the amount removed is measurable:
   stdlib/shared-library reads, bytecode caches, pip's scratch space, the
   command verdelta itself launched, and installer network traffic.

Placeholders used in normalized paths:

    $SITE  site-packages of the analysed venv    $VENV  the venv itself
    $HOME  the sandbox home (also the real home)  $TMP   the sandbox TMPDIR
    $WORK  the run directory                      $WHEELHOUSE  downloaded artifacts
    $HOSTENV  the interpreter running verdelta (download phase)
"""

from __future__ import annotations

import posixpath
import re
import shlex
from collections import Counter
from dataclasses import dataclass, field

from verdelta.attribution import UNATTRIBUTED, Attribution
from verdelta.events import FILE_KINDS, FILE_MUTATE_KINDS, FILE_READ_KINDS, Behavior, Event


@dataclass
class PathContext:
    """The directories of one traced run, recorded by the tracer in meta.json."""

    work: str
    home: str
    tmp: str
    venv: str | None = None
    site: str | None = None
    wheelhouse: str | None = None
    host_prefix: str | None = None
    real_home: str | None = None
    versions: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: dict) -> PathContext:
        return cls(
            work=data["work"],
            home=data["home"],
            tmp=data["tmp"],
            venv=data.get("venv"),
            site=data.get("site"),
            wheelhouse=data.get("wheelhouse"),
            host_prefix=data.get("host_prefix"),
            real_home=data.get("real_home"),
            versions=tuple(data.get("versions", ())),
        )

    def to_dict(self) -> dict:
        return {
            "work": self.work,
            "home": self.home,
            "tmp": self.tmp,
            "venv": self.venv,
            "site": self.site,
            "wheelhouse": self.wheelhouse,
            "host_prefix": self.host_prefix,
            "real_home": self.real_home,
            "versions": list(self.versions),
        }

    def substitutions(self) -> list[tuple[str, str]]:
        pairs = [
            (self.site, "$SITE"),
            (self.venv, "$VENV"),
            (self.wheelhouse, "$WHEELHOUSE"),
            (self.home, "$HOME"),
            (self.real_home, "$HOME"),
            (self.tmp, "$TMP"),
            (self.host_prefix, "$HOSTENV"),
            (self.work, "$WORK"),
        ]
        cleaned = [(posixpath.normpath(p), tok) for p, tok in pairs if p]
        # Longest prefix first: $SITE lives inside $VENV which lives inside $WORK.
        return sorted(cleaned, key=lambda pt: len(pt[0]), reverse=True)


_RANDOM_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # pip scratch dirs: pip-install-k2j3h4g5, pip-build-env-..., pip-req-build-...
    (re.compile(r"/pip-([a-z-]+?)-[a-z0-9_]{6,}(?=/|$)"), r"/pip-\1-*"),
    # pip per-package build dirs: <name>_<32 hex>
    (re.compile(r"/([A-Za-z0-9_.-]+?)_[0-9a-f]{32}(?=/|$)"), r"/\1_*"),
    # tempfile.mkdtemp / mkstemp names
    (re.compile(r"/tmp[a-z0-9_]{6,10}(?=/|$|\.)"), "/tmp*"),
    # tempfile names with an empty prefix, directly under the sandbox TMPDIR:
    # $TMP/omsnolrw, $TMP/neb15j8h (seen from pip/setuptools on real runs)
    (re.compile(r"(?<=^\$TMP)/[a-z0-9_]{8}(?=/|$)"), "/*"),
    # atomic bytecode writes: x.cpython-312.pyc.140231
    (re.compile(r"(\.pyc)\.\d+$"), r"\1.*"),
    (re.compile(r"^/proc/\d+(?=/|$)"), "/proc/<pid>"),
    (re.compile(r"^/dev/pts/\d+$"), "/dev/pts/*"),
    # metadata dirs carry versions: requests-2.31.0.dist-info
    (re.compile(r"/([^/]+?)-[^/-]+\.(dist-info|egg-info)(?=/|$)"), r"/\1-<ver>.\2"),
    (re.compile(r"(?<![0-9a-f])[0-9a-f]{32,64}(?![0-9a-f])"), "<hex>"),
]

# Reads/probes under these prefixes are runtime plumbing, not package behavior.
NOISE_READ_PREFIXES = (
    "/usr/lib/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
    "/usr/local/lib/python",
    "/usr/share/zoneinfo",
    "/usr/share/locale",
    "/usr/lib/locale",
    "/usr/include",
    "/etc/ld.so.",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/ssl/",
    "/dev/null",
    "/dev/urandom",
    "/dev/random",
    "/dev/tty",
    "/sys/devices/system/cpu",
    "/proc/<pid>/maps",
    "/proc/self/maps",
    "$SITE",
    "$VENV",
    "$WHEELHOUSE",
    "$HOSTENV",
)
# Local IPC sockets every process may touch.
NOISE_SOCKETS = (
    "unix:/var/run/nscd/socket",
    "unix:/run/nscd/socket",
    "unix:/run/systemd/resolve/io.systemd.Resolve",
    "unix:/run/systemd/userdb/",
)


_LOCAL_RESOLVER = re.compile(r"^(127\.\d+\.\d+\.\d+|\[::1\]):53$")
_NEEDS_QUOTES = re.compile(r"[\s'\"\\|;&<>()`!#~]")


def join_argv(tokens: list[str]) -> str:
    """Like shlex.join, but leaves $TOKENS and paths unquoted for readability."""
    return " ".join(shlex.quote(t) if (not t or _NEEDS_QUOTES.search(t)) else t for t in tokens)


@dataclass
class NormalizedRun:
    """The behaviors of one phase of one run, each with its supporting evidence."""

    behaviors: dict[Behavior, list[tuple[Event, Attribution]]] = field(default_factory=dict)
    dropped: Counter[str] = field(default_factory=Counter)

    def merge(self, other: NormalizedRun) -> None:
        for b, ev in other.behaviors.items():
            self.behaviors.setdefault(b, []).extend(ev)
        self.dropped.update(other.dropped)


class Normalizer:
    def __init__(self, ctx: PathContext) -> None:
        self.ctx = ctx
        self._subs = ctx.substitutions()
        self._version_patterns = [
            re.compile(
                rf"(?<=[-_=/]){re.escape(v)}(?=\.(?:tar|zip|whl|dist-info|egg-info)|[-_/]|$)"
            )
            for v in ctx.versions
            if v
        ]

    # -- strings --

    def path(self, path: str) -> str:
        p = posixpath.normpath(path) if path.startswith("/") else path
        for prefix, token in self._subs:
            if p == prefix or p.startswith(prefix + "/"):
                p = token + p[len(prefix) :]
                break
        for pattern, repl in _RANDOM_PATTERNS:
            p = pattern.sub(repl, p)
        for pattern in self._version_patterns:
            p = pattern.sub("<ver>", p)
        return p

    def argv(self, detail: str) -> str:
        """Normalize every path-like token of an exec argv string."""
        truncated = detail.endswith(" ...")
        text = detail[:-4] if truncated else detail
        try:
            tokens = shlex.split(text)
        except ValueError:
            tokens = text.split()
        out = []
        for tok in tokens:
            if "/" in tok:
                # normalize paths embedded after '=' too (e.g. --prefix=/tmp/x)
                key, sep, value = tok.partition("=")
                if sep and value.startswith("/"):
                    tok = f"{key}={self.path(value)}"
                elif tok.startswith("/"):
                    tok = self.path(tok)
            out.append(tok)
        joined = join_argv(out)
        if len(joined) > 300:
            joined = joined[:297] + "..."
        return joined + (" ..." if truncated else "")

    # -- events --

    def behavior(self, e: Event, phase: str) -> tuple[Behavior | None, str]:
        """Map one event to a Behavior, or (None, reason) if it is noise."""
        kind = e.kind
        if kind in ("chdir", "spawn"):
            return None, "internal"

        if kind in FILE_KINDS:
            target = self.path(e.target)
            if "/__pycache__/" in target:
                return None, "bytecode-cache"
            if target.startswith("$TMP/pip-") or target.startswith("/tmp/pip-"):
                return None, "pip-scratch"
            if kind in FILE_READ_KINDS and target.startswith(NOISE_READ_PREFIXES):
                return None, "runtime-read"
            if not target.startswith(("/", "$")):
                return None, "unresolved-relative-path"
            if "/https:/" in target or "/http:/" in target:
                # pip tried a URL as a local path (e.g. $WORK/https:/pypi.org/simple/x)
                return None, "url-as-path"
            if target.startswith("$WORK/") and phase != "import":
                # $WORK is verdelta's own version directory. Nothing legitimate lives
                # there except our wheelhouse/home/tmp (which have their own tokens);
                # what remains is build-backend scratch (build/, *.egg-info/) and
                # relative paths resolved against the wrong cwd. Writes that matter
                # land in $SITE, $HOME or system paths and are kept.
                return None, "build-scratch"
            if target.startswith("$TMP/tmp*/") and target.endswith(("/input.json", "/output.json")):
                return None, "build-hook-io"  # PEP 517 in-process hook files
            if phase == "install" and kind in FILE_MUTATE_KINDS and target.startswith("$SITE/"):
                # pip writing a package's files: one behavior per top-level entry.
                rel = target[len("$SITE/") :]
                if "/" in rel:
                    target = "$SITE/" + rel.split("/", 1)[0] + "/**"
                kind = "file_write" if kind in ("file_rename", "file_chmod") else kind
            return Behavior(kind, phase, target), ""

        if kind in ("connect", "bind"):
            if e.target.startswith(NOISE_SOCKETS):
                return None, "local-ipc"
            if kind == "connect" and _LOCAL_RESOLVER.match(e.target):
                return None, "dns-resolver"  # the hostname is captured as a dns behavior
            target = e.target
            if target.startswith("unix:"):
                target = "unix:" + self.path(target[5:])
            return Behavior(kind, phase, target), ""

        if kind == "dns":
            return Behavior("dns", phase, e.target.rstrip(".")), ""

        if kind == "exec":
            return Behavior("exec", phase, self.path(e.target), self.argv(e.detail)), ""

        return None, "unknown-kind"


def normalize_events(
    events: list[Event],
    phase: str,
    ctx: PathContext,
    attributions: dict[int, Attribution] | None = None,
) -> NormalizedRun:
    """Normalize all events of one phase trace."""
    norm = Normalizer(ctx)
    attributions = attributions or {}
    run = NormalizedRun()
    first_exec_seen = False
    for e in sorted(events, key=lambda ev: ev.seq):
        attr = attributions.get(e.seq, UNATTRIBUTED)
        if e.kind == "exec" and not first_exec_seen:
            first_exec_seen = True  # the command verdelta launched itself
            run.dropped["verdelta-command"] += 1
            continue
        if phase == "download" and e.kind in ("connect", "dns") and attr.method == "installer":
            run.dropped["installer-network"] += 1  # pip talking to the index
            continue
        behavior, reason = norm.behavior(e, phase)
        if behavior is None:
            run.dropped[reason] += 1
            continue
        run.behaviors.setdefault(behavior, []).append((e, attr))
    return run

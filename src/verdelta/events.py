"""Event model: the common language of the whole pipeline.

Two layers of data flow through verdelta:

* ``Event`` -- one raw observation parsed from one strace line. It keeps the
  process id, timestamp, and the original line (the *evidence*).
* ``Behavior`` -- a normalized, run-independent description of what happened
  (kind + phase + target). Behaviors are what we compare across runs and
  versions; events are what we show as proof.

Keep this file boring and stable: every other stage depends on it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# --- event kinds -----------------------------------------------------------

FILE_READ_KINDS = frozenset({"file_open", "dir_list", "probe"})
FILE_MUTATE_KINDS = frozenset(
    {"file_write", "file_delete", "file_rename", "file_chmod", "dir_create"}
)
FILE_KINDS = FILE_READ_KINDS | FILE_MUTATE_KINDS
NETWORK_KINDS = frozenset({"connect", "bind", "dns"})
PROCESS_KINDS = frozenset({"exec", "spawn"})
# Parsed so later stages can rebuild state (cwd, process tree); never reported.
INTERNAL_KINDS = frozenset({"chdir", "spawn"})

ALL_KINDS = FILE_KINDS | NETWORK_KINDS | PROCESS_KINDS | INTERNAL_KINDS

# --- phases -----------------------------------------------------------------

# download: pip fetches artifacts (may run sdist build code; network allowed)
# install:  pip installs from the local wheelhouse (network blocked)
# import:   python imports the package's top-level modules (network blocked)
PHASES = ("download", "install", "import")


def kind_family(kind: str) -> str:
    """Coarse grouping used by reports: file / network / process / probe."""
    if kind == "probe":
        return "probe"
    if kind in FILE_KINDS:
        return "file"
    if kind in NETWORK_KINDS:
        return "network"
    if kind in PROCESS_KINDS:
        return "process"
    return "internal"


@dataclass(frozen=True)
class Event:
    """One observed action, extracted from one (possibly stitched) trace line.

    frozen=True makes events immutable and hashable. Only kind/pid/target/detail
    take part in equality; raw/ts/seq are provenance.
    """

    kind: str  # see ALL_KINDS
    pid: int  # process (or thread) id that did it
    target: str  # path, host:port, hostname, or program
    detail: str = ""  # flags, argv, errno, ... -- context, not identity
    raw: str = field(default="", compare=False)  # original trace line = the evidence
    ts: float | None = field(default=None, compare=False)  # epoch seconds (strace -ttt)
    seq: int = field(default=0, compare=False)  # line number in the trace file


@dataclass(frozen=True, order=True)
class Behavior:
    """A normalized, comparable observation.

    Two runs "did the same thing" when they produce equal Behaviors. ``detail``
    is only filled where it changes meaning (the argv of an exec).
    """

    kind: str
    phase: str
    target: str
    detail: str = ""

    @property
    def family(self) -> str:
        return kind_family(self.kind)

    def label(self) -> str:
        text = f"{self.kind} {self.target}"
        if self.detail:
            text += f"  [{self.detail}]"
        return text

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "phase": self.phase,
            "target": self.target,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Behavior:
        return cls(data["kind"], data["phase"], data["target"], data.get("detail", ""))

    @classmethod
    def parse(cls, text: str) -> Behavior:
        """Parse the compact form used in rule examples: ``kind phase target [| detail]``."""
        main, _, detail = text.partition("|")
        kind, phase, target = main.strip().split(None, 2)
        return cls(kind, phase, target.strip(), detail.strip())

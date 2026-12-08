"""Who caused this? Map each event to the distribution responsible for it.

Methods, strongest first:

``path`` (high)
    The event touches a file that the inventory says belongs to dist X
    (e.g. pip writing ``site-packages/x/__init__.py``, or launching a console
    script that X installed).
``build-dir`` (high)
    The process -- or an ancestor -- changed into, or was launched from, pip's
    build directory for X (``/tmp/pip-install-*/x_<hash>``). This is how
    setup.py / build-backend code is identified at install time.
``process`` (inherits)
    The process was spawned by a process that was already attributed.
``import-order`` (low)
    Import phase only: the last module file this process opened belonged to X,
    so code running *now* most likely comes from X. Nested imports can fool
    this, which is why it is labelled low confidence.
``installer`` (medium)
    Download/install phase activity that is not attributable to any package:
    pip itself.

Anything else is ``none``. The report always shows the method and confidence,
so a reader can judge how much to trust the "caused by" line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from verdelta.events import FILE_KINDS, Event
from verdelta.inventory import Inventory, canonical_name

_BUILD_DIR = re.compile(
    r"/pip-(?:install|download|wheel|unpack)-[^/\s]+/(?P<name>[^/\s]+?)_[0-9a-f]{32}(?=/|\s|$|')"
)
_CODE_SUFFIXES = (".py", ".pyc", ".so", ".pth")
_CONFIDENCE_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Attribution:
    dist: str | None
    method: str  # path | build-dir | process | import-order | installer | none
    confidence: str  # high | medium | low | none

    def label(self) -> str:
        if self.method == "installer":
            return "installer (pip)"
        if self.dist is None:
            return "unattributed"
        return self.dist

    def to_dict(self) -> dict:
        return {"dist": self.dist, "method": self.method, "confidence": self.confidence}

    @classmethod
    def from_dict(cls, data: dict) -> Attribution:
        return cls(data.get("dist"), data["method"], data["confidence"])


UNATTRIBUTED = Attribution(None, "none", "none")
INSTALLER = Attribution(None, "installer", "medium")


def build_dir_owner(text: str) -> str | None:
    m = _BUILD_DIR.search(text)
    return canonical_name(m["name"]) if m else None


def attribute_events(
    events: list[Event], phase: str, inventory: Inventory | None = None
) -> dict[int, Attribution]:
    """Return ``{event.seq: Attribution}`` for every event of one phase trace."""
    owner: dict[int, Attribution] = {}  # pid -> attribution for everything it does
    last_module: dict[int, str] = {}  # pid -> dist of the last module file opened
    result: dict[int, Attribution] = {}

    for e in sorted(events, key=lambda ev: ev.seq):
        if e.kind == "spawn":
            child = int(e.target)
            if e.pid in owner:
                parent = owner[e.pid]
                method = parent.method if parent.method == "build-dir" else "process"
                owner[child] = Attribution(parent.dist, method, parent.confidence)
            elif phase == "import" and e.pid in last_module:
                owner[child] = Attribution(last_module[e.pid], "process", "low")
            if e.pid in last_module:
                last_module[child] = last_module[e.pid]
            continue

        if e.kind in ("chdir", "exec"):
            name = build_dir_owner(e.target if e.kind == "chdir" else f"{e.target} {e.detail}")
            if name:
                owner[e.pid] = Attribution(name, "build-dir", "high")
            elif e.kind == "exec" and inventory and (dist := inventory.owner_of(e.target)):
                owner[e.pid] = Attribution(dist, "path", "high")

        if inventory is not None and e.kind in FILE_KINDS:
            dist = inventory.owner_of(e.target)
            if dist:
                if (
                    phase == "import"
                    and e.kind == "file_open"
                    and e.target.endswith(_CODE_SUFFIXES)
                ):
                    last_module[e.pid] = dist
                result[e.seq] = Attribution(dist, "path", "high")
                continue

        if e.pid in owner:
            result[e.seq] = owner[e.pid]
        elif phase == "import" and e.pid in last_module:
            result[e.seq] = Attribution(last_module[e.pid], "import-order", "low")
        elif phase in ("download", "install"):
            result[e.seq] = INSTALLER
        else:
            result[e.seq] = UNATTRIBUTED
    return result


def strongest(attributions: list[Attribution]) -> Attribution:
    """Pick the most trustworthy attribution among several for one behavior."""
    if not attributions:
        return UNATTRIBUTED
    return max(attributions, key=lambda a: (_CONFIDENCE_ORDER[a.confidence], a.dist is not None))

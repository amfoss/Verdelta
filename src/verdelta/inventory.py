"""What got installed: distributions, their files, and their dependencies.

After the install phase, verdelta asks the venv's interpreter to describe every
installed distribution using ``importlib.metadata``. The interpreter is run with
``-I -S`` so that *no* ``.pth`` file executes: reading metadata must never run
package code outside a traced phase.

The inventory answers two questions for later stages:

* "which distribution owns this file?"  (attribution by path)
* "how is dist X reachable from the package the user asked about?"  (dependency chain)
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

# Run inside the analysed venv as:  python -I -S -c INVENTORY_SCRIPT <site-packages>
INVENTORY_SCRIPT = r"""
import json, sys
import importlib.metadata as md
site = sys.argv[1]
out = []
for d in md.distributions(path=[site]):
    try:
        files = [str(d.locate_file(f)) for f in (d.files or [])]
    except Exception:
        files = []
    tl = d.read_text("top_level.txt") or ""
    out.append({
        "name": d.metadata["Name"],
        "version": d.version,
        "files": files,
        "top_level": [x.strip() for x in tl.splitlines() if x.strip()],
        "requires": list(d.requires or []),
        "entry_points": [
            {"name": e.name, "group": e.group, "value": e.value} for e in d.entry_points
        ],
    })
json.dump({"site": site, "dists": out}, sys.stdout)
"""

_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_SKIP_IMPORTS = {"test", "tests", "testing", "docs", "doc", "examples", "example", "benchmarks"}

# Installer tooling present in every venv; never the subject of a report.
TOOLING = {"pip", "setuptools", "wheel", "distribute"}


def canonical_name(name: str) -> str:
    """PEP 503 normalization: 'Foo_Bar.baz' -> 'foo-bar-baz'."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class DistInfo:
    name: str
    version: str
    files: list[str] = field(default_factory=list)
    top_level: list[str] = field(default_factory=list)
    requires: list[str] = field(default_factory=list)
    entry_points: list[dict] = field(default_factory=list)

    @property
    def key(self) -> str:
        return canonical_name(self.name)

    def dependency_names(self) -> list[str]:
        """Runtime dependencies, ignoring ones only needed for optional extras."""
        names = []
        for req in self.requires:
            _, _, marker = req.partition(";")
            if "extra" in marker and "==" in marker:
                continue
            m = _REQ_NAME.match(req)
            if m:
                names.append(canonical_name(m.group(1)))
        return sorted(set(names))

    def import_names(self, site: str) -> list[str]:
        """Top-level importable modules this distribution provides."""
        names = [n for n in self.top_level if n.isidentifier()]
        if not names:
            for f in self.files:
                f = posixpath.normpath(f)
                if not f.startswith(site.rstrip("/") + "/"):
                    continue
                first = f[len(site.rstrip("/")) + 1 :].split("/", 1)
                head = first[0]
                if head.endswith((".dist-info", ".egg-info", ".data")) or head == "__pycache__":
                    continue
                if len(first) == 1:
                    if head.endswith(".py"):
                        names.append(head[:-3])
                    elif head.endswith(".so"):
                        names.append(head.split(".", 1)[0])
                elif first[1].endswith((".py", ".so")):
                    names.append(head)
        return sorted({n for n in names if n.isidentifier() and n not in _SKIP_IMPORTS})

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "files": self.files,
            "top_level": self.top_level,
            "requires": self.requires,
            "entry_points": self.entry_points,
        }


class Inventory:
    def __init__(self, site: str, dists: list[DistInfo]) -> None:
        self.site = posixpath.normpath(site)
        self.dists: dict[str, DistInfo] = {d.key: d for d in dists}
        self._path_owner: dict[str, str] = {}
        self._top_owner: dict[str, set[str]] = {}
        for d in dists:
            for f in d.files:
                p = posixpath.normpath(f)
                self._path_owner[p] = d.key
                if p.startswith(self.site + "/"):
                    head = p[len(self.site) + 1 :].split("/", 1)[0]
                    if head.endswith((".dist-info", ".egg-info")) or head == "__pycache__":
                        continue
                    head = head.split(".", 1)[0] if "/" not in p[len(self.site) + 1 :] else head
                    self._top_owner.setdefault(head, set()).add(d.key)

    # -- loading --

    @classmethod
    def from_dict(cls, data: dict) -> Inventory:
        dists = [
            DistInfo(
                name=d["name"],
                version=d.get("version", ""),
                files=d.get("files", []),
                top_level=d.get("top_level", []),
                requires=d.get("requires", []),
                entry_points=d.get("entry_points", []),
            )
            for d in data.get("dists", [])
        ]
        return cls(data.get("site", ""), dists)

    @classmethod
    def load(cls, path: Path) -> Inventory:
        return cls.from_dict(json.loads(path.read_text()))

    def to_dict(self) -> dict:
        return {"site": self.site, "dists": [d.to_dict() for d in self.dists.values()]}

    # -- queries --

    def get(self, name: str) -> DistInfo | None:
        return self.dists.get(canonical_name(name))

    def owner_of(self, path: str) -> str | None:
        """The distribution that installed ``path`` (or the package directory it sits in)."""
        p = posixpath.normpath(path)
        if p in self._path_owner:
            return self._path_owner[p]
        if p.startswith(self.site + "/"):
            rel = p[len(self.site) + 1 :]
            head = rel.split("/", 1)[0]
            if "/" not in rel:
                head = head.split(".", 1)[0]
            owners = self._top_owner.get(head, set())
            if len(owners) == 1:  # namespace packages shared by several dists stay ambiguous
                return next(iter(owners))
        return None

    def dependency_chain(self, root: str, target: str) -> list[str] | None:
        """Shortest requirement path root -> ... -> target, by distribution name."""
        root, target = canonical_name(root), canonical_name(target)
        if root not in self.dists:
            return None
        if root == target:
            return [self.dists[root].name]
        parent: dict[str, str | None] = {root: None}
        queue = deque([root])
        while queue:
            cur = queue.popleft()
            dist = self.dists.get(cur)
            if not dist:
                continue
            for dep in dist.dependency_names():
                if dep in parent:
                    continue
                parent[dep] = cur
                if dep == target:
                    chain = [dep]
                    node: str | None = cur
                    while node is not None:
                        chain.append(node)
                        node = parent[node]
                    return [self.dists[k].name if k in self.dists else k for k in reversed(chain)]
                queue.append(dep)
        return None

    def requirement_closure(self, root: str) -> list[str]:
        """Every distribution reachable from ``root`` (including root)."""
        root = canonical_name(root)
        seen = {root}
        queue = deque([root])
        while queue:
            dist = self.dists.get(queue.popleft())
            if not dist:
                continue
            for dep in dist.dependency_names():
                if dep not in seen:
                    seen.add(dep)
                    queue.append(dep)
        return sorted(seen)

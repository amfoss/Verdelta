"""Read pinned dependencies out of requirement and lock files, and compare two of them.

This is the input of ``verdelta check``: an update usually arrives as a change to a
dependency file (a Dependabot/Renovate PR, a hand edit), not as "name old new" typed
by a person. We support the formats a Python project is likely to have:

    requirements.txt (and pip-compile output)   name==1.2.3  [extras, markers, hashes]
    uv.lock, poetry.lock, pdm.lock, pylock.toml  TOML, [[package]] / [[packages]] tables
    Pipfile.lock                                 JSON, {"default": {name: {"version": "==1.2"}}}

Only exact pins are useful: a range like ``requests>=2`` says nothing about which
version is installed, so such lines are reported as *unpinned* and skipped.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from verdelta.inventory import canonical_name


class LockfileError(ValueError):
    pass


@dataclass(frozen=True)
class Pin:
    name: str  # as written
    version: str
    source: str  # file it came from

    @property
    def key(self) -> str:
        return canonical_name(self.name)


@dataclass
class PinSet:
    path: Path
    format: str  # requirements | uv.lock | poetry.lock | pdm.lock | pylock | Pipfile.lock
    pins: dict[str, Pin] = field(default_factory=dict)  # canonical name -> pin
    unpinned: list[str] = field(default_factory=list)  # lines we could not use

    def __len__(self) -> int:
        return len(self.pins)


# --- requirements.txt ------------------------------------------------------------

# name, optional [extras], then ==version; anything after ';' (markers) or '#' is dropped
_REQ_LINE = re.compile(
    r"""(?x)
    ^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)
    \s*(?:\[[^\]]*\])?            # [extras]
    \s*==\s*
    (?P<version>[A-Za-z0-9!.+*-]+)
    \s*$
    """
)
_REQ_ANY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*(?:[<>~!=]=?|===)")


def _join_continuations(text: str) -> list[str]:
    """pip allows a trailing backslash to continue a line (pip-compile hashes use it)."""
    lines: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        lines.append(buf + line)
        buf = ""
    if buf:
        lines.append(buf)
    return lines


def parse_requirements(text: str, source: str = "requirements.txt") -> PinSet:
    ps = PinSet(path=Path(source), format="requirements")
    for line in _join_continuations(text):
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue  # options such as -r, --index-url, --hash lines on their own
        req = line.split(";", 1)[0]  # drop environment markers
        req = re.sub(r"\s--hash=\S+", "", req).strip()  # inline hashes
        m = _REQ_LINE.match(req)
        if m:
            pin = Pin(m["name"], m["version"], source)
            ps.pins[pin.key] = pin
        elif _REQ_ANY.match(req) or re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", req):
            ps.unpinned.append(req)
        # URLs, editable installs and local paths are ignored: nothing on PyPI to trace
    return ps


# --- TOML lock files --------------------------------------------------------------


def _toml_pins(data: dict, source: str, fmt: str) -> PinSet:
    ps = PinSet(path=Path(source), format=fmt)
    tables = data.get("package") or data.get("packages") or []
    for entry in tables:
        name, version = entry.get("name"), entry.get("version")
        if not name or not version:
            continue
        pin = Pin(str(name), str(version), source)
        ps.pins[pin.key] = pin
    return ps


def parse_toml_lock(text: str, source: str) -> PinSet:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LockfileError(f"{source}: not valid TOML ({exc})") from exc
    lower = Path(source).name.lower()
    fmt = {"uv.lock": "uv.lock", "poetry.lock": "poetry.lock", "pdm.lock": "pdm.lock"}.get(
        lower, "pylock" if lower.startswith("pylock") else "toml-lock"
    )
    ps = _toml_pins(data, source, fmt)
    if not ps.pins and "package" not in data and "packages" not in data:
        raise LockfileError(f"{source}: no [[package]] tables; is this a lock file?")
    return ps


# --- Pipfile.lock ---------------------------------------------------------------------


def parse_pipfile_lock(text: str, source: str = "Pipfile.lock") -> PinSet:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LockfileError(f"{source}: not valid JSON ({exc})") from exc
    ps = PinSet(path=Path(source), format="Pipfile.lock")
    for section in ("default", "develop"):
        for name, spec in (data.get(section) or {}).items():
            version = (spec or {}).get("version", "")
            if version.startswith("=="):
                pin = Pin(name, version[2:], source)
                ps.pins.setdefault(pin.key, pin)
            else:
                ps.unpinned.append(f"{name}{version}")
    return ps


# --- dispatch -------------------------------------------------------------------------


def load_pins(path: Path) -> PinSet:
    """Pick the parser from the file name, then parse."""
    try:
        text = path.read_text()
    except OSError as exc:
        raise LockfileError(f"cannot read {path}: {exc}") from exc
    name = path.name.lower()
    if name == "pipfile.lock":
        return parse_pipfile_lock(text, str(path))
    if name.endswith(".lock") or name.startswith("pylock") or name.endswith(".toml"):
        return parse_toml_lock(text, str(path))
    return parse_requirements(text, str(path))


# --- comparison -------------------------------------------------------------------------


@dataclass(frozen=True)
class PinChange:
    name: str
    old: str | None  # None: dependency is new
    new: str | None  # None: dependency was removed

    @property
    def kind(self) -> str:
        if self.old is None:
            return "added"
        if self.new is None:
            return "removed"
        return "changed"

    def label(self) -> str:
        if self.kind == "added":
            return f"{self.name} (new) -> {self.new}"
        if self.kind == "removed":
            return f"{self.name} {self.old} -> (removed)"
        return f"{self.name} {self.old} -> {self.new}"


def compare_pins(old: PinSet, new: PinSet) -> list[PinChange]:
    """Every dependency whose pinned version differs, sorted by name.

    Transitive dependencies count exactly like direct ones: a lock file lists both,
    and an attack through a transitive dependency is the case we care about most.
    """
    changes: list[PinChange] = []
    for key in sorted(set(old.pins) | set(new.pins)):
        o, n = old.pins.get(key), new.pins.get(key)
        if o and n and o.version == n.version:
            continue
        changes.append(PinChange((n or o).name, o.version if o else None, n.version if n else None))
    return changes

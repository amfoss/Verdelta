"""Static signals from package artifacts (SRS FR-21). Nothing is executed.

Behavioral tracing sees what code *did*; these checks read what the artifacts
*declare*, and put that context next to the runtime changes: new dependencies,
new entry points, new ``.pth`` files, install hooks appearing in setup.py, a
switch from wheel to source distribution, and so on.

Archives are read in memory with size limits and never extracted.
"""

from __future__ import annotations

import configparser
import re
import sys
import tarfile
import tomllib
import zipfile
from dataclasses import dataclass, field
from email.parser import HeaderParser
from pathlib import Path

from verdelta.inventory import canonical_name

MAX_MEMBER_BYTES = 2 * 1024 * 1024
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_SDIST_EXT = (".tar.gz", ".tgz", ".tar.bz2", ".zip")

# GuardDog-style source patterns, applied to setup.py only (install-time code).
SETUP_PATTERNS: dict[str, tuple[str, str, re.Pattern[str]]] = {
    "cmdclass": ("custom install/build command (cmdclass)", "high", re.compile(r"\bcmdclass\s*=")),
    "network": (
        "network access",
        "high",
        re.compile(
            r"\b(urllib\.request|urlopen|requests\.(get|post)|http\.client|socket\.socket|urllib3)\b"
        ),
    ),
    "process": (
        "process execution",
        "medium",
        re.compile(r"\b(subprocess\.|os\.system|os\.popen|os\.exec\w*|Popen\()"),
    ),
    "obfuscation": (
        "decoding or dynamic execution",
        "high",
        re.compile(
            r"(b64decode|\bexec\s*\(|\beval\s*\(|marshal\.loads|zlib\.decompress|fromhex\s*\()"
        ),
    ),
    "home-access": (
        "home-directory or credential paths",
        "high",
        re.compile(r"(expanduser|Path\.home\(\)|\.ssh|\.aws|\.config/gcloud|environ\[)"),
    ),
}


@dataclass
class ArtifactInfo:
    path: str
    kind: str  # wheel | sdist
    name: str
    version: str
    requires: set[str] = field(default_factory=set)
    entry_points: set[str] = field(default_factory=set)
    top_level: set[str] = field(default_factory=set)
    pth_files: set[str] = field(default_factory=set)
    native_files: set[str] = field(default_factory=set)
    file_count: int = 0
    has_setup_py: bool = False
    setup_patterns: dict[str, list[str]] = field(default_factory=dict)  # key -> matching lines
    build_backend: str | None = None
    build_requires: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "file": Path(self.path).name,
            "kind": self.kind,
            "name": self.name,
            "version": self.version,
            "requires": sorted(self.requires),
            "entry_points": sorted(self.entry_points),
            "top_level": sorted(self.top_level),
            "pth_files": sorted(self.pth_files),
            "native_files": len(self.native_files),
            "file_count": self.file_count,
            "has_setup_py": self.has_setup_py,
            "setup_patterns": sorted(self.setup_patterns),
            "build_backend": self.build_backend,
        }


@dataclass
class StaticSignal:
    id: str
    title: str
    severity: str
    detail: str
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "detail": self.detail,
            "evidence": self.evidence,
            "kind": "observed (static)",
        }


def split_filename(filename: str) -> tuple[str, str] | None:
    """('requests', '2.31.0') from a wheel or sdist file name."""
    if filename.endswith(".whl"):
        parts = filename[:-4].split("-")
        return (parts[0], parts[1]) if len(parts) >= 5 else None
    for ext in _SDIST_EXT:
        if filename.endswith(ext):
            stem = filename[: -len(ext)]
            name, sep, version = stem.rpartition("-")
            return (name, version) if sep else None
    return None


def find_artifact(wheelhouse: Path, name: str, version: str) -> Path | None:
    want = canonical_name(name)
    matches = []
    for p in sorted(wheelhouse.iterdir()) if wheelhouse.is_dir() else []:
        nv = split_filename(p.name)
        if nv and canonical_name(nv[0]) == want and nv[1] == version:
            matches.append(p)
    # Prefer the wheel: that is what pip installs when both exist.
    matches.sort(key=lambda p: not p.name.endswith(".whl"))
    return matches[0] if matches else None


def _requirements(lines: list[str]) -> set[str]:
    names = set()
    for req in lines:
        _, _, marker = req.partition(";")
        if "extra" in marker and "==" in marker:
            continue
        m = _REQ_NAME.match(req)
        if m:
            names.add(canonical_name(m.group(1)))
    return names


def _entry_points(text: str) -> set[str]:
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str  # type: ignore[assignment]
    try:
        cp.read_string(text)
    except configparser.Error:
        return set()
    return {f"{sec}:{k}={v}" for sec in cp.sections() for k, v in cp.items(sec)}


def _scan_setup(text: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for key, (_, _, pattern) in SETUP_PATTERNS.items():
        hits = [ln.strip()[:160] for ln in text.splitlines() if pattern.search(ln)]
        if hits:
            found[key] = hits[:5]
    return found


def inspect_artifact(path: Path) -> ArtifactInfo:
    nv = split_filename(path.name) or (path.name, "")
    info = ArtifactInfo(str(path), "wheel" if path.name.endswith(".whl") else "sdist", *nv)

    if info.kind == "wheel":
        with zipfile.ZipFile(path) as zf:
            names = [n for n in zf.namelist() if not n.endswith("/")]
            info.file_count = len(names)

            def read(n: str) -> str:
                if zf.getinfo(n).file_size > MAX_MEMBER_BYTES:
                    return ""
                return zf.read(n).decode("utf-8", "replace")

            for n in names:
                top = n.split("/", 1)[0]
                if top.endswith(".dist-info"):
                    if n.endswith("/METADATA"):
                        meta = HeaderParser().parsestr(read(n))
                        info.requires = _requirements(meta.get_all("Requires-Dist") or [])
                    elif n.endswith("/entry_points.txt"):
                        info.entry_points = _entry_points(read(n))
                    continue
                if top.endswith(".data"):
                    continue
                if "/" not in n and n.endswith(".pth"):
                    info.pth_files.add(n)
                if n.endswith((".so", ".pyd", ".dylib")):
                    info.native_files.add(n)
                if "/" in n or n.endswith((".py", ".so", ".pyd")):
                    info.top_level.add(top.split(".", 1)[0] if "/" not in n else top)
        return info

    # sdist: tar.* or zip
    members: dict[str, bytes] = {}
    all_names: list[str] = []
    if path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as zf:
            for zi in zf.infolist():
                if zi.is_dir():
                    continue
                all_names.append(zi.filename)
                if zi.file_size <= MAX_MEMBER_BYTES and _sdist_wanted(zi.filename):
                    members[zi.filename] = zf.read(zi)
    else:
        with tarfile.open(path) as tf:
            for ti in tf:
                if not ti.isfile():
                    continue  # skip links/devices: never follow them
                all_names.append(ti.name)
                if ti.size <= MAX_MEMBER_BYTES and _sdist_wanted(ti.name):
                    fh = tf.extractfile(ti)
                    if fh:
                        members[ti.name] = fh.read()
    info.file_count = len(all_names)

    def rel(n: str) -> str:
        return n.split("/", 1)[1] if "/" in n else n

    for n in all_names:
        r = rel(n)
        if r.endswith((".so", ".pyd", ".c", ".cpp", ".pyx", ".rs")):
            info.native_files.add(r)
        if r.endswith(".pth") and "/" not in r:
            info.pth_files.add(r)
    for n, data in members.items():
        r = rel(n)
        text = data.decode("utf-8", "replace")
        if r == "setup.py":
            info.has_setup_py = True
            info.setup_patterns = _scan_setup(text)
        elif r == "PKG-INFO":
            meta = HeaderParser().parsestr(text)
            info.requires |= _requirements(meta.get_all("Requires-Dist") or [])
        elif r.endswith(".egg-info/requires.txt"):
            section_lines = []
            for ln in text.splitlines():
                if ln.startswith("["):
                    break  # extras sections follow the base requirements
                if ln.strip():
                    section_lines.append(ln.strip())
            info.requires |= _requirements(section_lines)
        elif r.endswith(".egg-info/entry_points.txt"):
            info.entry_points |= _entry_points(text)
        elif r == "pyproject.toml":
            try:
                pp = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            bs = pp.get("build-system", {})
            info.build_backend = bs.get("build-backend")
            info.build_requires = list(bs.get("requires", []))
            proj = pp.get("project", {})
            info.requires |= _requirements(proj.get("dependencies", []))
            for group, eps in (
                proj.get("entry-points", {})
                | {
                    "console_scripts": proj.get("scripts", {}),
                    "gui_scripts": proj.get("gui-scripts", {}),
                }
            ).items():
                for k, v in (eps or {}).items():
                    info.entry_points.add(f"{group}:{k}={v}")
    if info.has_setup_py and not info.build_backend:
        info.build_backend = "setuptools (legacy setup.py)"
    return info


def _sdist_wanted(name: str) -> bool:
    rel = name.split("/", 1)[1] if "/" in name else name
    return rel in ("setup.py", "PKG-INFO", "pyproject.toml") or rel.endswith(
        (".egg-info/requires.txt", ".egg-info/entry_points.txt")
    )


def single_signals(info: ArtifactInfo) -> list[StaticSignal]:
    """Signals about one artifact on its own (used by `scan`)."""
    out = []
    if info.pth_files:
        out.append(
            StaticSignal(
                "VD-STATIC-004",
                "Ships .pth startup files",
                "high",
                ", ".join(sorted(info.pth_files)),
                sorted(info.pth_files),
            )
        )
    for key, lines in info.setup_patterns.items():
        title, sev, _ = SETUP_PATTERNS[key]
        out.append(StaticSignal("VD-STATIC-006", f"setup.py: {title}", sev, key, lines))
    if info.kind == "sdist":
        out.append(
            StaticSignal(
                "VD-STATIC-009",
                "Installs from source (no wheel)",
                "info",
                "build code runs on the user's machine during install",
            )
        )
    return out


def compare_artifacts(old: ArtifactInfo, new: ArtifactInfo) -> list[StaticSignal]:
    """What the new artifact declares that the old one did not."""
    s: list[StaticSignal] = []
    added_deps = sorted(new.requires - old.requires)
    if added_deps:
        s.append(
            StaticSignal(
                "VD-STATIC-001", "New dependencies", "low", ", ".join(added_deps), added_deps
            )
        )
    removed = sorted(old.requires - new.requires)
    if removed:
        s.append(
            StaticSignal(
                "VD-STATIC-002", "Removed dependencies", "info", ", ".join(removed), removed
            )
        )
    eps = sorted(new.entry_points - old.entry_points)
    if eps:
        s.append(
            StaticSignal(
                "VD-STATIC-003",
                "New entry points / console scripts",
                "low",
                f"{len(eps)} added",
                eps,
            )
        )
    pth = sorted(new.pth_files - old.pth_files)
    if pth:
        s.append(
            StaticSignal("VD-STATIC-004", "New .pth startup files", "high", ", ".join(pth), pth)
        )
    for key in sorted(set(new.setup_patterns) - set(old.setup_patterns)):
        title, sev, _ = SETUP_PATTERNS[key]
        sid = "VD-STATIC-005" if key == "cmdclass" else "VD-STATIC-006"
        s.append(StaticSignal(sid, f"setup.py gained {title}", sev, key, new.setup_patterns[key]))
    native = sorted(new.native_files - old.native_files)
    if native and not old.native_files:
        s.append(
            StaticSignal(
                "VD-STATIC-007",
                "Native code introduced",
                "low",
                f"{len(native)} native/extension files",
                native[:10],
            )
        )
    if (old.build_backend or new.build_backend) and old.build_backend != new.build_backend:
        s.append(
            StaticSignal(
                "VD-STATIC-008",
                "Build backend changed",
                "low",
                f"{old.build_backend} -> {new.build_backend}",
            )
        )
    if old.kind == "wheel" and new.kind == "sdist":
        s.append(
            StaticSignal(
                "VD-STATIC-009",
                "Switched from wheel to source distribution",
                "medium",
                "install now runs the package's build code",
            )
        )
    tops = sorted(new.top_level - old.top_level)
    if tops:
        shadow = [t for t in tops if t in sys.stdlib_module_names]
        if shadow:
            s.append(
                StaticSignal(
                    "VD-STATIC-010",
                    "New module shadows the standard library",
                    "high",
                    ", ".join(shadow),
                    shadow,
                )
            )
        s.append(
            StaticSignal("VD-STATIC-011", "New top-level modules", "low", ", ".join(tops), tops)
        )
    return s


def compare_files(
    old_path: Path, new_path: Path
) -> tuple[ArtifactInfo, ArtifactInfo, list[StaticSignal]]:
    old, new = inspect_artifact(old_path), inspect_artifact(new_path)
    return old, new, compare_artifacts(old, new)

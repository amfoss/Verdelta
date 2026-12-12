"""Rule engine: declarative, explainable detection rules (SRS FR-16).

Every rule is one TOML file. A rule says *which normalized behaviors* it
matches and *why that matters*; it never contains code. Built-in rules live in
``verdelta/rules/builtin/``; users add their own with ``--rules-dir``.

The full specification (fields, matching semantics, ID scheme, review
checklist) is in ``docs/rule-standard.md``. In short::

    id = "VD-CRED-001"            # VD-<CATEGORY>-<NNN>, unique
    name = "ssh-key-access"       # kebab-case, unique
    title = "Accesses SSH keys"   # one line, shown in reports
    category = "credential-access"
    severity = "high"             # info | low | medium | high | critical
    description = "..."           # what the rule observes
    rationale = "..."             # why it matters -> the report's "assessed" line
    false_positives = "..."       # known benign causes
    references = ["https://..."]

    [match]                       # all given conditions must hold (AND);
    kinds = ["file_open"]         # list values are alternatives (OR)
    targets = ["$HOME/.ssh/*"]

    [[examples]]                  # self-tests, run by `verdelta rules test` and CI
    behavior = "file_open import $HOME/.ssh/id_rsa"
    expect = true
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
import tomllib
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from importlib import resources
from pathlib import Path

from verdelta.events import ALL_KINDS, PHASES, Behavior

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CATEGORIES = (
    "credential-access",
    "network",
    "execution",
    "persistence",
    "filesystem",
    "tampering",
    "reconnaissance",
    "evasion",
)
_ID_RE = re.compile(r"^VD-[A-Z]+-\d{3}$")
_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_TOP_KEYS = {
    "id", "name", "title", "category", "severity", "description", "rationale",
    "false_positives", "references", "match", "examples",
}  # fmt: skip
_REQUIRED = ("id", "name", "title", "category", "severity", "description", "rationale")
_MATCH_KEYS = {
    "kinds", "phases", "targets", "targets_regex", "exclude_targets", "exclude_targets_regex",
    "programs", "argv_regex", "exclude_argv_regex", "ports", "exclude_ports",
    "exclude_cidrs", "only_ip",
}  # fmt: skip


class RuleError(ValueError):
    def __init__(self, source: str, message: str) -> None:
        super().__init__(f"{source}: {message}")
        self.source = source


def split_endpoint(target: str) -> tuple[str | None, int | None]:
    """'1.2.3.4:443' -> ('1.2.3.4', 443); '[::1]:53' -> ('::1', 53); unix:... -> (None, None)."""
    if target.startswith("unix:"):
        return None, None
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, sep, port = target.rpartition(":")
        if not sep:
            return target, None
    return host, int(port) if port.isdigit() else None


def _ip(host: str | None):
    if not host:
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


@dataclass
class Rule:
    id: str
    name: str
    title: str
    category: str
    severity: str
    description: str
    rationale: str
    false_positives: str = ""
    references: list[str] = field(default_factory=list)
    kinds: frozenset[str] = frozenset()
    phases: frozenset[str] = frozenset()
    targets: tuple[str, ...] = ()
    targets_regex: tuple[re.Pattern[str], ...] = ()
    exclude_targets: tuple[str, ...] = ()
    exclude_targets_regex: tuple[re.Pattern[str], ...] = ()
    programs: tuple[str, ...] = ()
    argv_regex: tuple[re.Pattern[str], ...] = ()
    exclude_argv_regex: tuple[re.Pattern[str], ...] = ()
    ports: frozenset[int] = frozenset()
    exclude_ports: frozenset[int] = frozenset()
    exclude_cidrs: tuple = ()
    only_ip: bool = False
    examples: list[tuple[Behavior, bool]] = field(default_factory=list)
    source: str = ""

    def matches(self, b: Behavior) -> bool:
        if b.kind not in self.kinds:
            return False
        if self.phases and b.phase not in self.phases:
            return False
        t = b.target
        if self.targets and not any(fnmatchcase(t, g) for g in self.targets):
            return False
        if self.targets_regex and not any(r.search(t) for r in self.targets_regex):
            return False
        if any(fnmatchcase(t, g) for g in self.exclude_targets):
            return False
        if any(r.search(t) for r in self.exclude_targets_regex):
            return False
        if self.programs and not any(fnmatchcase(posixpath.basename(t), p) for p in self.programs):
            return False
        if self.argv_regex and not any(r.search(b.detail) for r in self.argv_regex):
            return False
        if any(r.search(b.detail) for r in self.exclude_argv_regex):
            return False
        if self.ports or self.exclude_ports or self.exclude_cidrs or self.only_ip:
            host, port = split_endpoint(t)
            ip = _ip(host)
            if self.only_ip and ip is None:
                return False
            if self.ports and port not in self.ports:
                return False
            if port is not None and port in self.exclude_ports:
                return False
            if ip is not None and any(ip in net for net in self.exclude_cidrs):
                return False
        return True

    @property
    def specificity(self) -> int:
        """How many positive conditions narrow the rule; generic rules rank last on ties."""
        return sum(
            bool(x)
            for x in (
                self.targets,
                self.targets_regex,
                self.programs,
                self.argv_regex,
                self.ports,
                self.phases,
            )
        )

    def summary(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "rationale": self.rationale,
        }


def _str_list(src: str, data: dict, key: str) -> list[str]:
    value = data.get(key, [])
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise RuleError(src, f"'{key}' must be a list of strings")
    return value


def _regexes(src: str, data: dict, key: str) -> tuple[re.Pattern[str], ...]:
    out = []
    for pat in _str_list(src, data, key):
        try:
            out.append(re.compile(pat))
        except re.error as exc:
            raise RuleError(src, f"bad regex in '{key}': {pat!r} ({exc})") from exc
    return tuple(out)


def rule_from_dict(data: dict, source: str) -> Rule:
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise RuleError(source, f"unknown keys {sorted(unknown)}")
    for key in _REQUIRED:
        if not isinstance(data.get(key), str) or not data[key].strip():
            raise RuleError(source, f"missing or empty '{key}'")
    if not _ID_RE.match(data["id"]):
        raise RuleError(source, f"id {data['id']!r} must look like VD-CATEGORY-001")
    if not _NAME_RE.match(data["name"]):
        raise RuleError(source, f"name {data['name']!r} must be kebab-case")
    if data["severity"] not in SEVERITIES:
        raise RuleError(source, f"severity must be one of {SEVERITIES}")
    if data["category"] not in CATEGORIES:
        raise RuleError(source, f"category must be one of {CATEGORIES}")

    match = data.get("match")
    if not isinstance(match, dict):
        raise RuleError(source, "missing [match] table")
    unknown = set(match) - _MATCH_KEYS
    if unknown:
        raise RuleError(source, f"unknown [match] keys {sorted(unknown)}")
    kinds = _str_list(source, match, "kinds")
    if not kinds:
        raise RuleError(source, "[match].kinds must list at least one event kind")
    bad = [k for k in kinds if k not in ALL_KINDS]
    if bad:
        raise RuleError(source, f"unknown kinds {bad}")
    phases = _str_list(source, match, "phases")
    bad = [p for p in phases if p not in PHASES]
    if bad:
        raise RuleError(source, f"unknown phases {bad}")
    ports = match.get("ports", [])
    exclude_ports = match.get("exclude_ports", [])
    for key, val in (("ports", ports), ("exclude_ports", exclude_ports)):
        if not isinstance(val, list) or not all(isinstance(p, int) for p in val):
            raise RuleError(source, f"'{key}' must be a list of integers")
    try:
        cidrs = tuple(
            ipaddress.ip_network(c, strict=False) for c in _str_list(source, match, "exclude_cidrs")
        )
    except ValueError as exc:
        raise RuleError(source, f"bad CIDR: {exc}") from exc

    rule = Rule(
        id=data["id"],
        name=data["name"],
        title=data["title"].strip(),
        category=data["category"],
        severity=data["severity"],
        description=" ".join(data["description"].split()),
        rationale=" ".join(data["rationale"].split()),
        false_positives=" ".join(data.get("false_positives", "").split()),
        references=_str_list(source, data, "references"),
        kinds=frozenset(kinds),
        phases=frozenset(phases),
        targets=tuple(_str_list(source, match, "targets")),
        targets_regex=_regexes(source, match, "targets_regex"),
        exclude_targets=tuple(_str_list(source, match, "exclude_targets")),
        exclude_targets_regex=_regexes(source, match, "exclude_targets_regex"),
        programs=tuple(_str_list(source, match, "programs")),
        argv_regex=_regexes(source, match, "argv_regex"),
        exclude_argv_regex=_regexes(source, match, "exclude_argv_regex"),
        ports=frozenset(ports),
        exclude_ports=frozenset(exclude_ports),
        exclude_cidrs=cidrs,
        only_ip=bool(match.get("only_ip", False)),
        source=source,
    )

    examples = data.get("examples", [])
    if not isinstance(examples, list) or not examples:
        raise RuleError(source, "at least one [[examples]] entry is required")
    for ex in examples:
        if not isinstance(ex, dict) or "behavior" not in ex or "expect" not in ex:
            raise RuleError(source, "each example needs 'behavior' and 'expect'")
        try:
            rule.examples.append((Behavior.parse(ex["behavior"]), bool(ex["expect"])))
        except ValueError as exc:
            raise RuleError(source, f"bad example {ex['behavior']!r}: {exc}") from exc
    if not any(expect for _, expect in rule.examples):
        raise RuleError(source, "examples must include at least one expect = true")
    return rule


def load_rule_file(path: Path) -> Rule:
    try:
        data = tomllib.loads(path.read_text())
    except tomllib.TOMLDecodeError as exc:
        raise RuleError(str(path), f"invalid TOML: {exc}") from exc
    return rule_from_dict(data, path.name)


class RuleSet:
    def __init__(self, rules: list[Rule]) -> None:
        seen_ids: dict[str, str] = {}
        seen_names: dict[str, str] = {}
        for r in rules:
            if r.id in seen_ids:
                raise RuleError(r.source, f"duplicate id {r.id} (also in {seen_ids[r.id]})")
            if r.name in seen_names:
                raise RuleError(r.source, f"duplicate name {r.name} (also in {seen_names[r.name]})")
            seen_ids[r.id] = r.source
            seen_names[r.name] = r.source
        self.rules = sorted(rules, key=lambda r: r.id)

    def __len__(self) -> int:
        return len(self.rules)

    def __iter__(self):
        return iter(self.rules)

    def get(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.id == rule_id), None)

    def match(self, behavior: Behavior) -> list[Rule]:
        """Matching rules, most severe first; on ties the more specific rule first."""
        hits = [r for r in self.rules if r.matches(behavior)]
        return sorted(hits, key=lambda r: (-SEVERITY_RANK[r.severity], -r.specificity, r.id))

    def self_test(self) -> list[str]:
        """Run every rule's examples. Returns human-readable failures."""
        failures = []
        for r in self.rules:
            for behavior, expect in r.examples:
                if r.matches(behavior) != expect:
                    verb = "should match" if expect else "should NOT match"
                    failures.append(
                        f"{r.id} ({r.source}) {verb}: {behavior.label()} [{behavior.phase}]"
                    )
        return failures

    @classmethod
    def load(cls, extra_dirs: list[Path] | None = None, builtin: bool = True) -> RuleSet:
        rules: list[Rule] = []
        if builtin:
            root = resources.files("verdelta.rules") / "builtin"
            for entry in sorted(root.iterdir(), key=lambda e: e.name):
                if entry.name.endswith(".toml"):
                    rules.append(rule_from_dict(tomllib.loads(entry.read_text()), entry.name))
        for d in extra_dirs or []:
            d = Path(d)
            if not d.is_dir():
                raise RuleError(str(d), "rules directory not found")
            rules.extend(load_rule_file(p) for p in sorted(d.glob("*.toml")))
        return cls(rules)

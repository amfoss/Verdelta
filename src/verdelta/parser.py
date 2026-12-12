"""Parse ``strace -f`` output into Events.

Expected invocation (see ``tracer.py``)::

    strace -f -ttt -s 512 -o FILE -e trace=%file,%network,%process CMD

Line anatomy (with -f and -ttt, each line starts with the pid, then a timestamp)::

    12345 1733480000.123456 openat(AT_FDCWD, "/etc/hosts", O_RDONLY|O_CLOEXEC) = 3
    ^pid  ^epoch time       ^syscall(arguments...)                            ^return

The timestamp is optional so hand-written fixtures and older traces still parse.
Output written to a terminal uses ``[pid 12345]`` instead of a bare pid; both work.

Split calls. When syscalls from several processes interleave, strace writes
one call over two lines::

    12345 openat(AT_FDCWD, "/etc/hosts" <unfinished ...>
    12345 <... openat resumed>) = 3

The parser stitches these back together per pid and counts how many it joined.

What we extract (everything else is ignored):

    file:    open/openat/creat, stat-family + access (as probes), unlink, rename,
             mkdir, chmod, symlink/link, truncate, chdir (for path resolution)
    network: connect, bind, DNS queries (hostnames decoded from sendto/sendmmsg)
    process: execve/execveat, clone/clone3/fork/vfork
"""

from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass, field

from verdelta.events import Event

# --- line-level regexes ------------------------------------------------------

_PREFIX = re.compile(
    r"""(?x)
    ^(?:\[pid\s+(?P<pid1>\d+)\]|(?P<pid2>\d+))\s+          # "12345" or "[pid 12345]"
    (?:(?P<ts>\d+\.\d+|\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+)?   # -ttt or -tt timestamp
    (?P<body>.*)$
    """
)
# Greedy args: the *last* ") = " on the line is the real return separator.
_CALL = re.compile(
    r"""(?xs)
    ^(?P<name>\w+)\((?P<args>.*)\)\s+=\s+
    (?P<ret>-?\d+|\?|0x[0-9a-fA-F]+)
    (?:\s+(?P<err>E[A-Z0-9]+))?
    """
)
_UNFINISHED = re.compile(r"\s*<unfinished \.\.\.>\s*$")
_RESUMED = re.compile(r"^<\.\.\. (?P<name>\w+) resumed>\s?(?P<rest>.*)$")
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')

# --- syscall groups ----------------------------------------------------------

# name -> index of the path argument
_OPEN_CALLS = {"open": 0, "openat": 1, "openat2": 1, "creat": 0}
_PROBE_CALLS = {
    "stat": 0, "lstat": 0, "stat64": 0, "lstat64": 0,
    "newfstatat": 1, "fstatat64": 1, "statx": 1,
    "access": 0, "faccessat": 1, "faccessat2": 1,
    "readlink": 0, "readlinkat": 1,
}  # fmt: skip
_DELETE_CALLS = {"unlink": 0, "unlinkat": 1, "rmdir": 0}
_MKDIR_CALLS = {"mkdir": 0, "mkdirat": 1}
_CHMOD_CALLS = {"chmod": (0, 1), "fchmodat": (1, 2), "fchmodat2": (1, 2)}
_TRUNCATE_CALLS = {"truncate": 0, "truncate64": 0}
_RENAME_CALLS = {"rename": (0, 1), "renameat": (1, 3), "renameat2": (1, 3)}
_LINK_CALLS = {"symlink": (0, 1), "symlinkat": (0, 2), "link": (0, 1), "linkat": (1, 3)}
_SPAWN_CALLS = {"clone", "clone3", "fork", "vfork"}
_SEND_CALLS = {"sendto", "sendmmsg", "sendmsg"}

_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")

_DNS_QTYPES = {1: "A", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}

# --- small helpers -------------------------------------------------------------


def split_args(text: str) -> list[str]:
    """Split a syscall argument list on top-level commas.

    Commas inside strings, {structs}, [arrays] and (calls) are kept.
    """
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    i = 0
    while i < len(text):
        c = text[i]
        if in_str:
            cur.append(c)
            if c == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            cur.append(c)
        elif c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            depth -= 1
            cur.append(c)
        elif c == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    tail = "".join(cur).strip()
    if tail or parts:
        parts.append(tail)
    return parts


_SIMPLE_ESCAPES = {
    "n": 10, "t": 9, "r": 13, "v": 11, "f": 12, "a": 7, "b": 8,
    "\\": 92, '"': 34, "'": 39, "?": 63,
}  # fmt: skip


def decode_cstring(body: str) -> bytes:
    """Decode the inside of a strace "quoted string" (C escapes) to bytes."""
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if c != "\\" or i + 1 >= n:
            out.extend(c.encode("utf-8", "surrogateescape"))
            i += 1
            continue
        nxt = body[i + 1]
        if nxt == "x":
            m = re.match(r"[0-9a-fA-F]{1,2}", body[i + 2 :])
            if m:
                out.append(int(m.group(), 16))
                i += 2 + len(m.group())
                continue
        if nxt in "01234567":
            m = re.match(r"[0-7]{1,3}", body[i + 1 :])
            assert m is not None
            out.append(int(m.group(), 8) & 0xFF)
            i += 1 + len(m.group())
            continue
        if nxt in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[nxt])
            i += 2
            continue
        out.extend(nxt.encode())
        i += 2
    return bytes(out)


def unquote(arg: str) -> str | None:
    """Return the string value of a quoted argument, or None if it is not a string."""
    m = _QUOTED.match(arg.strip())
    if not m:
        return None
    return decode_cstring(m.group(1)).decode("utf-8", "surrogateescape")


def parse_dns_query(payload: bytes) -> tuple[str, str] | None:
    """Extract (hostname, qtype) from a raw DNS query packet, or None."""
    if len(payload) < 17:
        return None
    flags = payload[2]
    qdcount = int.from_bytes(payload[4:6], "big")
    if flags & 0x80 or qdcount != 1:  # must be a query with exactly one question
        return None
    labels: list[str] = []
    i = 12
    while i < len(payload):
        length = payload[i]
        if length == 0:
            i += 1
            break
        if length > 63 or i + 1 + length > len(payload):
            return None
        try:
            labels.append(payload[i + 1 : i + 1 + length].decode("ascii"))
        except UnicodeDecodeError:
            return None
        i += 1 + length
    else:
        return None
    if not labels or i + 2 > len(payload):
        return None
    name = ".".join(labels).lower()
    if not re.fullmatch(r"[a-z0-9_.-]+", name):
        return None
    qtype = int.from_bytes(payload[i : i + 2], "big")
    return name, _DNS_QTYPES.get(qtype, str(qtype))


def parse_sockaddr(arg: str) -> tuple[str, str, int | None] | None:
    """Parse a strace sockaddr struct into (family, host, port).

    Returns e.g. ("inet", "151.101.0.223", 443), ("inet6", "::1", 53),
    ("unix", "/run/docker.sock", None). None for families we ignore.
    """
    fam = re.search(r"sa_family=(AF_\w+)", arg)
    if not fam:
        return None
    family = fam.group(1)
    if family == "AF_INET":
        port = re.search(r"sin_port=htons\((\d+)\)", arg)
        addr = re.search(r'sin_addr=inet_addr\("([^"]+)"\)', arg)
        if port and addr:
            return "inet", addr.group(1), int(port.group(1))
    elif family == "AF_INET6":
        port = re.search(r"sin6_port=htons\((\d+)\)", arg)
        addr = re.search(r'inet_pton\(AF_INET6,\s*"([^"]+)"', arg)
        if port and addr:
            host = addr.group(1)
            if host.startswith("::ffff:") and "." in host:  # IPv4-mapped
                return "inet", host[7:], int(port.group(1))
            return "inet6", host, int(port.group(1))
    elif family == "AF_UNIX":
        path = re.search(r'sun_path=(@?"(?:[^"\\]|\\.)*")', arg)
        if path:
            raw = path.group(1)
            abstract = raw.startswith("@")
            value = unquote(raw.lstrip("@")) or ""
            return "unix", ("@" + value if abstract else value), None
    return None


def format_endpoint(family: str, host: str, port: int | None) -> str:
    if family == "unix":
        return f"unix:{host}"
    if family == "inet6":
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _argv_from_array(arg: str) -> list[str]:
    return [
        decode_cstring(m.group(1)).decode("utf-8", "surrogateescape") for m in _QUOTED.finditer(arg)
    ]


# --- the parser -------------------------------------------------------------------


@dataclass
class ParseResult:
    events: list[Event]
    lines: int = 0
    stitched: int = 0  # split calls joined back together
    orphaned: int = 0  # halves of split calls we could not join
    ignored_calls: dict[str, int] = field(default_factory=dict)  # seen but not modeled

    def stats(self) -> dict:
        return {
            "lines": self.lines,
            "events": len(self.events),
            "stitched": self.stitched,
            "orphaned": self.orphaned,
        }


class TraceParser:
    """Stateful parser for one trace file.

    State is needed for three things: joining split lines, resolving relative
    paths against each process's working directory, and remembering which
    sockets talk to DNS (port 53) so we can decode the hostnames sent on them.
    """

    def __init__(self, initial_cwd: str | None = None) -> None:
        self.initial_cwd = initial_cwd
        self.cwd: dict[int, str] = {}
        self.pending: dict[int, tuple[str | None, str]] = {}
        self.dns_sockets: set[tuple[int, str]] = set()
        self.result = ParseResult(events=[])

    # -- public API --

    def feed(self, line: str, seq: int = 0) -> list[Event]:
        self.result.lines += 1
        line = line.strip()
        m = _PREFIX.match(line)
        if not m:
            return []
        pid = int(m["pid1"] or m["pid2"])
        ts_text = m["ts"]
        body = m["body"]

        if body.startswith(("+++", "---")):  # exit / signal notices
            return []

        if _UNFINISHED.search(body):
            self.pending[pid] = (ts_text, _UNFINISHED.sub("", body))
            return []

        if r := _RESUMED.match(body):
            if pid not in self.pending:
                self.result.orphaned += 1
                return []
            ts_text, head = self.pending.pop(pid)
            body = head + r["rest"]
            self.result.stitched += 1
            line = f"{pid} {ts_text + ' ' if ts_text else ''}{body}"

        call = _CALL.match(body)
        if not call:
            return []
        ts = _parse_ts(ts_text)
        events = self._dispatch(pid, call["name"], call["args"], call["ret"], call["err"] or "")
        return [Event(e.kind, e.pid, e.target, e.detail, raw=line, ts=ts, seq=seq) for e in events]

    def finish(self) -> ParseResult:
        self.result.orphaned += len(self.pending)
        self.pending.clear()
        return self.result

    # -- helpers --

    def _resolve(self, pid: int, dirfd: str | None, path: str) -> str:
        if path.startswith("/"):
            return posixpath.normpath(path)
        base = None
        if dirfd is None or dirfd == "AT_FDCWD":
            base = self.cwd.get(pid, self.initial_cwd)
        if base is None:
            return path  # relative to an unknown directory: keep as observed
        return posixpath.normpath(posixpath.join(base, path))

    def _path_arg(self, pid: int, args: list[str], index: int) -> str | None:
        if index >= len(args):
            return None
        path = unquote(args[index])
        if not path:  # "" with AT_EMPTY_PATH means "the fd itself"
            return None
        dirfd = args[index - 1] if index > 0 else None
        return self._resolve(pid, dirfd, path)

    def _dispatch(self, pid: int, name: str, raw_args: str, ret: str, err: str) -> list[Event]:
        failed = ret.startswith("-")
        args = split_args(raw_args)

        if name in _OPEN_CALLS:
            path = self._path_arg(pid, args, _OPEN_CALLS[name])
            if path is None:
                return []
            idx = _OPEN_CALLS[name] + 1
            flags = (
                "O_CREAT|O_WRONLY" if name == "creat" else (args[idx] if idx < len(args) else "")
            )
            if failed:
                # The file was *looked for*, not touched. Still useful: credential
                # hunters probe many paths that do not exist.
                return [Event("probe", pid, path, err or "failed")]
            if any(f in flags for f in _WRITE_FLAGS):
                return [Event("file_write", pid, path, flags)]
            if "O_DIRECTORY" in flags:
                return [Event("dir_list", pid, path, flags)]
            return [Event("file_open", pid, path, flags)]

        if name in _PROBE_CALLS:
            path = self._path_arg(pid, args, _PROBE_CALLS[name])
            if path is None:
                return []
            return [Event("probe", pid, path, err or "exists")]

        if failed and name not in ("connect",) and name not in _SEND_CALLS:
            return []  # a failed mutation changed nothing; a failed exec ran nothing

        if name in _DELETE_CALLS:
            path = self._path_arg(pid, args, _DELETE_CALLS[name])
            return [Event("file_delete", pid, path)] if path else []

        if name in _MKDIR_CALLS:
            path = self._path_arg(pid, args, _MKDIR_CALLS[name])
            return [Event("dir_create", pid, path)] if path else []

        if name in _CHMOD_CALLS:
            p_idx, m_idx = _CHMOD_CALLS[name]
            path = self._path_arg(pid, args, p_idx)
            mode = args[m_idx] if m_idx < len(args) else ""
            return [Event("file_chmod", pid, path, mode)] if path else []

        if name in _TRUNCATE_CALLS:
            path = self._path_arg(pid, args, _TRUNCATE_CALLS[name])
            return [Event("file_write", pid, path, "truncate")] if path else []

        if name in _RENAME_CALLS:
            src_i, dst_i = _RENAME_CALLS[name]
            src = self._path_arg(pid, args, src_i)
            dst = self._path_arg(pid, args, dst_i)
            return [Event("file_rename", pid, dst, f"from {src}")] if dst else []

        if name in _LINK_CALLS:
            src_i, dst_i = _LINK_CALLS[name]
            target = unquote(args[src_i]) if src_i < len(args) else None
            dst = self._path_arg(pid, args, dst_i)
            return [Event("file_write", pid, dst, f"{name} -> {target}")] if dst else []

        if name == "chdir":
            path = self._path_arg(pid, args, 0)
            if path:
                self.cwd[pid] = path
                return [Event("chdir", pid, path)]
            return []

        if name in ("connect", "bind"):
            if len(args) < 2:
                return []
            sock = parse_sockaddr(args[1])
            if not sock:
                return []
            family, host, port = sock
            if name == "bind":
                if family == "unix" or not port:
                    return []  # port 0 = ephemeral client port, not a listener
                return [Event("bind", pid, format_endpoint(family, host, port))]
            if port == 53:
                self.dns_sockets.add((pid, args[0]))
            # Failed connects are kept: *trying* to reach a host is the signal,
            # and in the sandbox the network is down so most attempts fail.
            return [Event("connect", pid, format_endpoint(family, host, port), err)]

        if name in _SEND_CALLS:
            return self._dns_events(pid, args, raw_args)

        if name in ("execve", "execveat"):
            p_idx = 0 if name == "execve" else 1
            prog = self._path_arg(pid, args, p_idx)
            argv_arg = args[p_idx + 1] if p_idx + 1 < len(args) else "[]"
            argv = _argv_from_array(argv_arg)
            truncated = argv_arg.rstrip("]").rstrip().endswith("...")
            detail = shlex.join(argv) + (" ..." if truncated else "")
            return [Event("exec", pid, prog or "?", detail)]

        if name in _SPAWN_CALLS:
            if not ret.isdigit():
                return []
            child = int(ret)
            parent_cwd = self.cwd.get(pid, self.initial_cwd)
            if parent_cwd:
                self.cwd[child] = parent_cwd
            kind = "thread" if "CLONE_THREAD" in raw_args else "process"
            return [Event("spawn", pid, str(child), kind)]

        self.result.ignored_calls[name] = self.result.ignored_calls.get(name, 0) + 1
        return []

    def _dns_events(self, pid: int, args: list[str], raw_args: str) -> list[Event]:
        """Decode DNS questions sent on a socket.

        A packet counts if it was sent to port 53 explicitly, on a socket we saw
        connect to port 53, or -- as a fallback -- if it parses as a well-formed
        query (marked "heuristic").
        """
        to_dns = bool(args) and (pid, args[0]) in self.dns_sockets
        if len(args) > 4:
            sock = parse_sockaddr(args[4])
            if sock and sock[2] == 53:
                to_dns = True
        events = []
        seen = set()
        for m in _QUOTED.finditer(raw_args):
            q = parse_dns_query(decode_cstring(m.group(1)))
            if q and q[0] not in seen:
                seen.add(q[0])
                detail = q[1] if to_dns else f"{q[1]} (heuristic)"
                events.append(Event("dns", pid, q[0], detail))
        return events


def _parse_ts(text: str | None) -> float | None:
    if not text:
        return None
    if ":" in text:
        h, m, s = text.split(":")
        return int(h) * 3600 + int(m) * 60 + float(s)
    return float(text)


# --- convenience entry points ----------------------------------------------------


def parse_line(line: str) -> Event | None:
    """Parse one self-contained line (no stitching, no cwd state)."""
    events = TraceParser().feed(line)
    return events[0] if events else None


def parse_trace(text: str, initial_cwd: str | None = None) -> ParseResult:
    parser = TraceParser(initial_cwd=initial_cwd)
    for seq, line in enumerate(text.splitlines(), start=1):
        parser.result.events.extend(parser.feed(line, seq))
    return parser.finish()

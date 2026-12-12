"""Parser tests, driven by the committed fixture trace.

The fixture is hand-made but mimics real `strace -f` output line by line;
when the VM is up we swap in a real trace and these assertions tell us
instantly what the parser misses.
"""

from pathlib import Path

from verdelta.parser import parse_line, parse_trace

FIXTURE = Path(__file__).parent / "fixtures" / "sample.strace"


def result():
    return parse_trace(FIXTURE.read_text())


def test_successful_opens_are_captured():
    opens = [e for e in result().events if e.kind == "file_open"]
    paths = {e.target for e in opens}
    assert "/usr/lib/python3.12/json/__init__.py" in paths
    assert "/home/user/.venv/lib/python3.12/site-packages/requests/__init__.py" in paths


def test_failed_open_is_dropped():
    paths = {e.target for e in result().events if e.kind.startswith("file")}
    assert "/usr/lib/python3.12/nonexistent.py" not in paths


def test_write_flags_classify_as_file_write():
    writes = [e for e in result().events if e.kind == "file_write"]
    assert [e.target for e in writes] == ["/tmp/pip-build-x7f2/wheel.lock"]


def test_connects_keep_failures_too():
    connects = {e.target for e in result().events if e.kind == "connect"}
    assert connects == {"151.101.0.223:443", "203.0.113.66:8443"}


def test_execs_and_spawns():
    evs = result().events
    execs = {e.target for e in evs if e.kind == "exec"}
    assert execs == {"/usr/bin/python3", "/usr/bin/gcc"}
    spawns = [e for e in evs if e.kind == "spawn"]
    assert len(spawns) == 1
    assert spawns[0].pid == 4021 and spawns[0].target == "4055"


def test_split_lines_are_stitched_back_together():
    r = result()
    assert r.stitched == 1
    assert r.orphaned == 0
    hosts = [e for e in r.events if e.target == "/etc/hosts"]
    assert len(hosts) == 1 and hosts[0].pid == 4055 and hosts[0].kind == "file_open"
    # the evidence line is the reassembled call, not either half
    assert "<unfinished" not in hosts[0].raw and "resumed" not in hosts[0].raw


def test_uninteresting_line_returns_none():
    assert parse_line('4021 write(1, "done\\n", 5) = 5') is None


# --- extended syscall coverage ------------------------------------------------

from verdelta.parser import parse_dns_query, split_args  # noqa: E402


def one(line: str):
    events = parse_trace(line).events
    assert len(events) == 1, events
    return events[0]


def test_timestamps_and_bracket_pid_prefix():
    e = one('[pid  4021] 1733480000.250000 openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3')
    assert e.pid == 4021 and e.ts == 1733480000.25 and e.target == "/etc/passwd"


def test_failed_open_becomes_probe_not_access():
    e = one('7 openat(AT_FDCWD, "/home/u/.aws/credentials", O_RDONLY) = -1 ENOENT (No such file)')
    assert e.kind == "probe" and e.detail == "ENOENT"


def test_stat_family_are_probes():
    e = one('7 newfstatat(AT_FDCWD, "/home/u/.ssh", {st_mode=S_IFDIR|0700, ...}, 0) = 0')
    assert (e.kind, e.target, e.detail) == ("probe", "/home/u/.ssh", "exists")


def test_directory_open_is_listing():
    e = one('7 openat(AT_FDCWD, "/home/u/.ssh", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 3')
    assert e.kind == "dir_list"


def test_relative_paths_resolve_against_chdir_and_inherit_on_clone():
    trace = "\n".join(
        [
            '10 chdir("/tmp/pip-install-ab12cd34/evil_0123456789abcdef0123456789abcdef") = 0',
            "10 clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|SIGCHLD) = 11",
            '11 openat(AT_FDCWD, "setup.py", O_RDONLY) = 3',
        ]
    )
    events = parse_trace(trace).events
    assert events[-1].target.endswith("evil_0123456789abcdef0123456789abcdef/setup.py")


def test_initial_cwd_used_for_relative_paths():
    e = parse_trace('5 openat(AT_FDCWD, "data/x.txt", O_RDONLY) = 3', initial_cwd="/w").events[0]
    assert e.target == "/w/data/x.txt"


def test_mutations_rename_unlink_mkdir_chmod_symlink():
    trace = "\n".join(
        [
            '5 rename("/tmp/a", "/home/u/.bashrc") = 0',
            '5 unlinkat(AT_FDCWD, "/home/u/notes.txt", 0) = 0',
            '5 mkdir("/home/u/.config/autostart", 0755) = 0',
            '5 chmod("/tmp/payload", 0755) = 0',
            '5 symlink("/tmp/payload", "/home/u/.local/bin/ls") = 0',
            '5 unlink("/nope") = -1 ENOENT (No such file or directory)',
        ]
    )
    got = [(e.kind, e.target) for e in parse_trace(trace).events]
    assert got == [
        ("file_rename", "/home/u/.bashrc"),
        ("file_delete", "/home/u/notes.txt"),
        ("dir_create", "/home/u/.config/autostart"),
        ("file_chmod", "/tmp/payload"),
        ("file_write", "/home/u/.local/bin/ls"),
    ]


def test_connect_ipv6_mapped_and_unix():
    trace = "\n".join(
        [
            "5 connect(3, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), "
            'inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH',
            "5 connect(4, {sa_family=AF_INET6, sin6_port=htons(80), "
            'inet_pton(AF_INET6, "::ffff:192.0.2.9", &sin6_addr)}, 28) = 0',
            '5 connect(5, {sa_family=AF_UNIX, sun_path="/var/run/docker.sock"}, 110) = 0',
        ]
    )
    assert [e.target for e in parse_trace(trace).events] == [
        "[2001:db8::1]:443",
        "192.0.2.9:80",
        "unix:/var/run/docker.sock",
    ]


def test_dns_hostname_decoded_from_sendto_on_resolver_socket():
    query = (
        r"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        r"\x04evil\x07example\x03com\x00\x00\x01\x00\x01"
    )
    trace = "\n".join(
        [
            '5 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.53")}, 16) = 0',
            f'5 sendto(3, "{query}", 33, MSG_NOSIGNAL, NULL, 0) = 33',
        ]
    )
    dns = [e for e in parse_trace(trace).events if e.kind == "dns"]
    assert [(e.target, e.detail) for e in dns] == [("evil.example.com", "A")]


def test_dns_from_sendmmsg_with_octal_escapes():
    # strace's default escaping: octal and C escapes mixed with printable bytes
    a = r"\22\64\1\0\0\1\0\0\0\0\0\0\10pastebin\3com\0\0\1\0\1"
    aaaa = r"\22\65\1\0\0\1\0\0\0\0\0\0\10pastebin\3com\0\0\34\0\1"
    line = (
        f'5 sendmmsg(3, [{{msg_hdr={{msg_name=NULL, msg_iov=[{{iov_base="{a}", iov_len=30}}]}}}}, '
        f'{{msg_hdr={{msg_name=NULL, msg_iov=[{{iov_base="{aaaa}", iov_len=30}}]}}}}], 2, MSG_NOSIGNAL) = 2'
    )
    dns = [e for e in parse_trace(line).events if e.kind == "dns"]
    assert [e.target for e in dns] == ["pastebin.com"]  # A + AAAA collapse to one host


def test_parse_dns_query_rejects_garbage_and_responses():
    assert parse_dns_query(b"hello world, definitely not dns") is None
    response = bytearray(
        b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01"
    )
    assert parse_dns_query(bytes(response)) is None


def test_execve_argv_and_failed_exec_dropped():
    trace = "\n".join(
        [
            '5 execve("/usr/local/bin/curl", ["curl"], 0x1 /* 3 vars */) = -1 ENOENT (No such file)',
            '5 execve("/usr/bin/curl", ["curl", "-s", "http://x/y z"], 0x1 /* 3 vars */) = 0',
        ]
    )
    events = parse_trace(trace).events
    assert len(events) == 1
    assert events[0].target == "/usr/bin/curl" and events[0].detail == "curl -s 'http://x/y z'"


def test_clone3_thread_flagged():
    e = one(
        "5 clone3({flags=CLONE_VM|CLONE_FS|CLONE_THREAD|CLONE_SIGHAND, exit_signal=0}, 88) = 77"
    )
    assert (e.kind, e.target, e.detail) == ("spawn", "77", "thread")


def test_bind_listener_but_not_ephemeral():
    trace = "\n".join(
        [
            '5 bind(3, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("0.0.0.0")}, 16) = 0',
            '5 bind(4, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("0.0.0.0")}, 16) = 0',
        ]
    )
    assert [e.target for e in parse_trace(trace).events] == ["0.0.0.0:4444"]


def test_split_args_respects_nesting_and_quotes():
    assert split_args('3, "a, b", {x=1, y=[2, 3]}, f(4, 5)') == [
        "3",
        '"a, b"',
        "{x=1, y=[2, 3]}",
        "f(4, 5)",
    ]


def test_orphan_resume_counted():
    r = parse_trace("9 <... openat resumed>) = 3")
    assert r.orphaned == 1 and not r.events


def test_exit_and_signal_lines_ignored():
    r = parse_trace("5 +++ exited with 0 +++\n5 --- SIGCHLD {si_signo=SIGCHLD} ---")
    assert not r.events

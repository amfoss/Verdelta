from verdelta.attribution import INSTALLER
from verdelta.events import Behavior, Event
from verdelta.normalize import Normalizer, PathContext, normalize_events

CTX = PathContext(
    work="/w/run-1",
    home="/w/run-1/home",
    tmp="/w/run-1/tmp",
    venv="/w/run-1/venv",
    site="/w/run-1/venv/lib/python3.12/site-packages",
    wheelhouse="/w/wheelhouse",
    real_home="/home/analyst",
    versions=("2.0",),
)
N = Normalizer(CTX)


def test_longest_prefix_wins():
    assert N.path("/w/run-1/venv/lib/python3.12/site-packages/x/a.py") == "$SITE/x/a.py"
    assert N.path("/w/run-1/venv/bin/python") == "$VENV/bin/python"
    assert N.path("/w/run-1/home/.ssh/id_rsa") == "$HOME/.ssh/id_rsa"
    assert N.path("/home/analyst/.ssh/id_rsa") == "$HOME/.ssh/id_rsa"  # real home too
    assert N.path("/w/run-1/notes") == "$WORK/notes"


def test_random_names_masked():
    assert N.path("/w/run-1/tmp/pip-build-env-a1b2c3d4/overlay") == "$TMP/pip-build-env-*/overlay"
    assert N.path("/w/run-1/tmp/tmpk2_9xq7z/payload") == "$TMP/tmp*/payload"
    assert N.path("/proc/4242/environ") == "/proc/<pid>/environ"
    assert (
        N.path("/w/run-1/tmp/pip-install-x1y2z3w4/evil_0123456789abcdef0123456789abcdef/setup.py")
        == "$TMP/pip-install-*/evil_*/setup.py"
    )


def test_versions_masked_in_metadata_and_artifact_names():
    assert N.path("/w/wheelhouse/demo-2.0.tar.gz") == "$WHEELHOUSE/demo-<ver>.tar.gz"
    assert N.path("/x/site-packages/requests-2.31.0.dist-info/RECORD").endswith(
        "requests-<ver>.dist-info/RECORD"
    )
    assert N.path("/opt/lib-2.0.5/x") == "/opt/lib-2.0.5/x"  # not a whole-version match


def test_argv_paths_normalized_and_readable():
    detail = "/w/run-1/venv/bin/python /w/run-1/tmp/tmpabc12345/x.py --prefix=/w/run-1/venv"
    assert N.argv(detail) == "$VENV/bin/python $TMP/tmp*/x.py --prefix=$VENV"


def run(events, phase="import", attrs=None):
    return normalize_events(events, phase, CTX, attrs)


def test_first_exec_is_verdelta_own_command():
    events = [
        Event("exec", 1, "/w/run-1/venv/bin/python", "python -c x", seq=1),
        Event("exec", 2, "/bin/sh", "sh -c id", seq=2),
    ]
    nr = run(events)
    assert [b.target for b in nr.behaviors] == ["/bin/sh"]
    assert nr.dropped["verdelta-command"] == 1


def test_noise_reasons():
    events = [
        Event("exec", 1, "/x", seq=1),
        Event("file_open", 1, "/usr/lib/python3.12/os.py", seq=2),
        Event(
            "file_write", 1, "/w/run-1/venv/lib/python3.12/site-packages/a/__pycache__/b.pyc", seq=3
        ),
        Event("file_write", 1, "/w/run-1/tmp/pip-unpack-abcdef12/x", seq=4),
        Event("connect", 1, "127.0.0.53:53", seq=5),
        Event("connect", 1, "unix:/var/run/nscd/socket", seq=6),
        Event("spawn", 1, "2", "process", seq=7),
    ]
    nr = run(events)
    assert not nr.behaviors
    assert set(nr.dropped) == {
        "verdelta-command",
        "runtime-read",
        "bytecode-cache",
        "pip-scratch",
        "dns-resolver",
        "local-ipc",
        "internal",
    }


def test_install_writes_collapse_per_top_level_but_pth_stays():
    site = CTX.site
    events = [
        Event("exec", 1, "/x", seq=1),
        Event("file_write", 1, f"{site}/pkg/a.py", seq=2),
        Event("file_write", 1, f"{site}/pkg/sub/b.py", seq=3),
        Event("file_write", 1, f"{site}/hook.pth", seq=4),
    ]
    nr = run(events, phase="install")
    assert set(nr.behaviors) == {
        Behavior("file_write", "install", "$SITE/pkg/**"),
        Behavior("file_write", "install", "$SITE/hook.pth"),
    }
    assert len(nr.behaviors[Behavior("file_write", "install", "$SITE/pkg/**")]) == 2


def test_import_phase_site_writes_are_not_collapsed():
    events = [
        Event("exec", 1, "/x", seq=1),
        Event("file_write", 1, f"{CTX.site}/requests/api.py", seq=2),
    ]
    assert Behavior("file_write", "import", "$SITE/requests/api.py") in run(events).behaviors


def test_installer_network_dropped_in_download_phase_only():
    events = [Event("exec", 1, "/x", seq=1), Event("connect", 1, "151.101.0.223:443", seq=2)]
    attrs = {2: INSTALLER}
    assert not normalize_events(events, "download", CTX, attrs).behaviors
    assert normalize_events(events, "install", CTX, attrs).behaviors


# --- lessons from the first real Linux run (vd-demo 1.0 -> 2.0, 2026-12-12) ------------


def test_unprefixed_tempfile_names_collapse():
    # pip/setuptools create 8-char temp names with no "tmp" prefix directly in TMPDIR;
    # old and new runs get different names, which showed up as +/- noise in the diff.
    assert N.path("/w/run-1/tmp/omsnolrw") == "$TMP/*"
    assert N.path("/w/run-1/tmp/neb15j8h/x") == "$TMP/*/x"
    assert N.path("/w/run-1/tmp/pip-build-env-a1b2c3d4") == "$TMP/pip-build-env-*"  # unchanged
    assert N.path("/w/run-1/tmp/payload") == "$TMP/payload"  # 7 chars: a real name, kept


def test_build_scratch_and_url_as_path_are_noise_outside_import():
    events = [
        Event("dir_create", 1, "/w/run-1/build/lib/vd_demo", seq=1),
        Event("file_write", 1, "/w/run-1/vd_demo.egg-info/PKG-INFO", seq=2),
        Event("probe", 1, "/w/run-1/https:/pypi.org/simple/setuptools", seq=3),
        Event("file_write", 1, "/w/run-1/tmp/tmpa1b2c3d4/output.json", seq=4),
        Event("file_write", 1, "/w/run-1/home/.bashrc", seq=5),  # the one that matters
    ]
    nr = run(events, phase="install")
    assert [b.target for b in nr.behaviors] == ["$HOME/.bashrc"]
    assert nr.dropped["build-scratch"] == 2
    assert nr.dropped["url-as-path"] == 1
    assert nr.dropped["build-hook-io"] == 1


def test_work_dir_writes_are_kept_at_import():
    # At import there is no build; a package writing into the working directory
    # is its own behavior and must stay visible.
    nr = run([Event("file_write", 1, "/w/run-1/dropped.bin", seq=1)], phase="import")
    assert [b.target for b in nr.behaviors] == ["$WORK/dropped.bin"]

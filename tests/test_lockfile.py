"""Lock/requirements parsing and pin comparison (input side of `verdelta check`)."""

from pathlib import Path

import pytest

from verdelta.lockfile import (
    LockfileError,
    compare_pins,
    load_pins,
    parse_pipfile_lock,
    parse_requirements,
    parse_toml_lock,
)

REQS = """\
# pip-compile output
requests==2.31.0 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
Django[argon2]==5.0.6 ; python_version >= "3.10"
urllib3==2.2.1 --hash=sha256:cccc
--index-url https://example.invalid/simple
-r other.txt
flask>=3.0            # range, not a pin
numpy
-e ./local-package
git+https://github.com/x/y.git#egg=y
"""


def test_requirements_pins_extras_markers_hashes():
    ps = parse_requirements(REQS)
    assert {k: p.version for k, p in ps.pins.items()} == {
        "requests": "2.31.0",
        "django": "5.0.6",
        "urllib3": "2.2.1",
    }
    assert ps.pins["django"].name == "Django"
    assert ps.unpinned == ["flask>=3.0", "numpy"]


def test_uv_lock():
    text = """\
version = 1
[[package]]
name = "requests"
version = "2.32.3"
[[package]]
name = "Evil_Helper"
version = "0.4"
"""
    ps = parse_toml_lock(text, "uv.lock")
    assert ps.format == "uv.lock"
    assert ps.pins["evil-helper"].version == "0.4"
    assert len(ps) == 2


def test_toml_without_packages_is_rejected():
    with pytest.raises(LockfileError):
        parse_toml_lock('[tool]\nname = "x"\n', "pyproject.toml")


def test_pipfile_lock():
    text = '{"default": {"requests": {"version": "==2.31.0"}, "flask": {"version": ">=3"}}}'
    ps = parse_pipfile_lock(text)
    assert ps.pins["requests"].version == "2.31.0"
    assert ps.unpinned == ["flask>=3"]


def test_load_dispatches_on_file_name(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("a==1\n")
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "a"\nversion = "2"\n')
    (tmp_path / "Pipfile.lock").write_text('{"default": {"a": {"version": "==3"}}}')
    assert load_pins(tmp_path / "requirements.txt").pins["a"].version == "1"
    assert load_pins(tmp_path / "poetry.lock").pins["a"].version == "2"
    assert load_pins(tmp_path / "Pipfile.lock").pins["a"].version == "3"


def test_compare_finds_changed_added_removed_and_ignores_same():
    old = parse_requirements("requests==2.31.0\nurllib3==2.2.1\ngone==1.0\n")
    new = parse_requirements("Requests==2.32.3\nurllib3==2.2.1\nevil-helper==0.4\n")
    changes = compare_pins(old, new)
    assert [(c.name, c.old, c.new, c.kind) for c in changes] == [
        ("evil-helper", None, "0.4", "added"),
        ("gone", "1.0", None, "removed"),
        ("Requests", "2.31.0", "2.32.3", "changed"),
    ]
    assert changes[2].label() == "Requests 2.31.0 -> 2.32.3"

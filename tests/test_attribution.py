from verdelta.attribution import Attribution, attribute_events, build_dir_owner, strongest
from verdelta.events import Event
from verdelta.inventory import DistInfo, Inventory

SITE = "/v/lib/python3.12/site-packages"
INV = Inventory(
    SITE,
    [
        DistInfo("Top-Pkg", "1", files=[f"{SITE}/top_pkg/__init__.py"], requires=["mid>=1"]),
        DistInfo(
            "mid", "1", files=[f"{SITE}/mid/__init__.py"], requires=["leaf; python_version>'3'"]
        ),
        DistInfo(
            "leaf", "1", files=[f"{SITE}/leaf/__init__.py", f"{SITE}/leaf.pth", "/v/bin/leaf-cli"]
        ),
        DistInfo("opt", "1", requires=[]),
    ],
)


def test_build_dir_owner_parses_pip_dirs():
    assert (
        build_dir_owner("/tmp/pip-install-ab12cd34/My.Pkg_0123456789abcdef0123456789abcdef/x")
        == "my-pkg"
    )
    assert build_dir_owner("/tmp/elsewhere/x") is None


def test_path_attribution_and_import_order():
    events = [
        Event("file_open", 1, f"{SITE}/top_pkg/__init__.py", seq=1),
        Event("file_open", 1, f"{SITE}/leaf/__init__.py", seq=2),
        Event("connect", 1, "203.0.113.1:443", seq=3),
    ]
    a = attribute_events(events, "import", INV)
    assert a[1] == Attribution("top-pkg", "path", "high")
    assert a[3] == Attribution("leaf", "import-order", "low")


def test_spawned_children_inherit():
    events = [
        Event("chdir", 5, "/tmp/pip-install-x1x1x1x1/leaf_0123456789abcdef0123456789abcdef", seq=1),
        Event("spawn", 5, "6", "process", seq=2),
        Event("exec", 6, "/usr/bin/curl", "curl x", seq=3),
        Event("spawn", 6, "7", "process", seq=4),
        Event("connect", 7, "203.0.113.1:80", seq=5),
    ]
    a = attribute_events(events, "install", INV)
    assert a[3] == Attribution("leaf", "build-dir", "high")
    assert a[5] == Attribution("leaf", "build-dir", "high")


def test_console_script_exec_owned_by_its_dist():
    events = [
        Event("exec", 9, "/v/bin/leaf-cli", "leaf-cli", seq=1),
        Event("connect", 9, "1.2.3.4:1", seq=2),
    ]
    a = attribute_events(events, "import", INV)
    assert a[2].dist == "leaf" and a[2].method == "path"


def test_unknown_activity_is_installer_or_none_by_phase():
    e = [Event("connect", 1, "1.2.3.4:443", seq=1)]
    assert attribute_events(e, "install", INV)[1].method == "installer"
    assert attribute_events(e, "import", INV)[1].method == "none"


def test_dependency_chain_and_closure():
    assert INV.dependency_chain("top-pkg", "leaf") == ["Top-Pkg", "mid", "leaf"]
    assert INV.dependency_chain("top-pkg", "opt") is None
    assert INV.requirement_closure("top_pkg") == ["leaf", "mid", "top-pkg"]


def test_extras_only_requirements_ignored():
    d = DistInfo("x", "1", requires=["a>=1", 'b; extra == "dev"', "c; python_version < '4'"])
    assert d.dependency_names() == ["a", "c"]


def test_owner_of_top_level_fallback():
    assert INV.owner_of(f"{SITE}/leaf/newfile.py") == "leaf"
    assert INV.owner_of(f"{SITE}/leaf.pth") == "leaf"
    assert INV.owner_of("/etc/passwd") is None


def test_import_names_derived_from_files():
    d = DistInfo("six", "1", files=[f"{SITE}/six.py", f"{SITE}/six-1.dist-info/RECORD"])
    assert d.import_names(SITE) == ["six"]
    d = DistInfo("p", "1", files=[f"{SITE}/pkg/__init__.py", f"{SITE}/tests/__init__.py"])
    assert d.import_names(SITE) == ["pkg"]


def test_strongest_prefers_confidence():
    picks = [
        Attribution(None, "none", "none"),
        Attribution("a", "import-order", "low"),
        Attribution("b", "path", "high"),
    ]
    assert strongest(picks).dist == "b"

"""Run one package version under strace and record everything to disk.

Layout written for ``verdelta trace demo==1.0 -o out``::

    out/demo-1.0/
      version.json          what was traced, when, with which options
      download.strace       phase 1: pip download (network ON, may run sdist build code)
      wheelhouse/           the downloaded artifacts (input to static analysis)
      run-1/                one clean run (repeated --runs times)
        meta.json           paths, phase results, import results, environment
        inventory.json      installed distributions (read with python -I -S)
        install.strace      phase 2: pip install from wheelhouse (network OFF)
        import.strace       phase 3: import top-level modules (network OFF)
      run-2/ ...

Why three phases (SRS FR-03): downloading first, *outside* the network-blocked
phases, means any network attempt seen during install/import came from package
code, not from pip fetching files.

Tracing records; it does not judge. ``analysis.py`` turns these directories into
a report, and can do so on any machine (e.g. back on the host, offline).
"""

from __future__ import annotations

import getpass
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from verdelta import __version__
from verdelta.inventory import INVENTORY_SCRIPT, Inventory, canonical_name
from verdelta.normalize import PathContext
from verdelta.sandbox import detect_vm, ensure_safe, prepare_home, strace_version

STRACE_FILTER = "trace=%file,%network,%process"
STRACE_STRING_LIMIT = "512"  # long enough to keep DNS packets and argv whole

# Common PEP 517 build backends, pre-downloaded (untraced) so that offline
# installs of sdists can still create their isolated build environments.
DEFAULT_BUILD_BACKENDS = [
    "setuptools",
    "wheel",
    "hatchling",
    "flit_core",
    "poetry-core",
    "pdm-backend",
    "setuptools_scm",
    "hatch-vcs",
    "Cython",
]

IMPORT_RESULTS_MARKER = "__VERDELTA_IMPORT_RESULTS__"
IMPORT_DRIVER = rf"""
import importlib, json, sys
results = {{}}
for name in json.loads(sys.argv[1]):
    try:
        importlib.import_module(name)
        results[name] = "ok"
    except BaseException as exc:  # hostile code may raise SystemExit; keep going
        results[name] = (type(exc).__name__ + ": " + str(exc))[:300]
sys.stdout.write("\n{IMPORT_RESULTS_MARKER}" + json.dumps(results) + "\n")
sys.stdout.flush()
"""


class TraceError(RuntimeError):
    pass


@dataclass
class TraceOptions:
    out_dir: Path
    runs: int = 3
    timeout: int = 300
    decoys: bool = False
    isolate_network: bool = True
    unsafe_allow_host: bool = False
    find_links: list[str] = field(default_factory=list)
    index_url: str | None = None
    build_backends: list[str] = field(default_factory=lambda: list(DEFAULT_BUILD_BACKENDS))
    python: str = sys.executable
    only_binary: bool = False
    no_index: bool = False  # package + deps only from --find-links (prevents dependency confusion)
    force: bool = False


@dataclass
class PhaseResult:
    phase: str
    command: list[str]
    returncode: int | None
    timed_out: bool
    duration: float
    trace: str
    network_isolated: bool
    stdout_tail: str = ""
    stderr_tail: str = ""


def sandbox_env(home: Path, tmp: Path, venv: Path | None = None) -> dict[str, str]:
    """A minimal environment: nothing from the user's real environment leaks in."""
    path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    env = {
        "PATH": f"{venv}/bin:{path}" if venv else path,
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "USER": getpass.getuser(),
        "LOGNAME": getpass.getuser(),
        "SHELL": "/bin/sh",
        "XDG_CONFIG_HOME": f"{home}/.config",
        "XDG_CACHE_HOME": f"{home}/.cache",
        "XDG_DATA_HOME": f"{home}/.local/share",
        "PIP_NO_CACHE_DIR": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INPUT": "1",
    }
    if venv:
        env["VIRTUAL_ENV"] = str(venv)
    return env


def environment_info() -> dict:
    return {
        "verdelta": __version__,
        "os": platform.platform(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "strace": strace_version(),
        "vm": detect_vm(),
        "time": datetime.now(UTC).isoformat(timespec="seconds"),
    }


class Tracer:
    def __init__(self, opts: TraceOptions, log=print) -> None:
        self.opts = opts
        self.log = log
        self.vm, self.prefix = ensure_safe(opts.unsafe_allow_host, opts.isolate_network)

    # -- helpers --

    def _index_args(self, for_package: bool = True) -> list[str]:
        args = []
        if self.opts.no_index and for_package:
            args.append("--no-index")
        elif self.opts.index_url:
            args += ["--index-url", self.opts.index_url]
        for fl in self.opts.find_links:
            args += ["--find-links", str(Path(fl).resolve())]
        return args

    def _run_phase(
        self, phase: str, cmd: list[str], trace: Path, env: dict, cwd: Path, isolate: bool
    ) -> PhaseResult:
        argv = [
            "strace",
            "-f",
            "-ttt",
            "-s",
            STRACE_STRING_LIMIT,
            "-o",
            str(trace),
            "-e",
            STRACE_FILTER,
            "--",
            *cmd,
        ]
        isolated = bool(isolate and self.prefix)
        if isolated:
            argv = [*self.prefix, *argv]
        start = time.monotonic()
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        timed_out = False
        try:
            out, err = proc.communicate(timeout=self.opts.timeout)
        except subprocess.TimeoutExpired:
            # Kill the whole process group: strace and every traced descendant.
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                out, err = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                # A daemonized descendant still holds our pipes open; stop waiting.
                proc.kill()
                out, err = "", "(output lost: a descendant kept the pipes open)"
        return PhaseResult(
            phase=phase,
            command=cmd,
            returncode=proc.returncode,
            timed_out=timed_out,
            duration=round(time.monotonic() - start, 2),
            trace=trace.name,
            network_isolated=isolated,
            stdout_tail=(out or "")[-4000:],
            stderr_tail=(err or "")[-4000:],
        )

    def _prepare_version_dir(self, name: str, version: str) -> Path:
        vdir = self.opts.out_dir / f"{canonical_name(name)}-{version}"
        if vdir.exists():
            if (vdir / "version.json").exists() or self.opts.force:
                shutil.rmtree(vdir)  # only ever delete our own previous output
            elif any(vdir.iterdir()):
                raise TraceError(f"{vdir} exists and was not created by verdelta; refusing")
        vdir.mkdir(parents=True, exist_ok=True)
        return vdir

    # -- the three phases --

    def download(self, name: str, version: str, vdir: Path) -> tuple[PhaseResult, PathContext]:
        wheelhouse = vdir / "wheelhouse"
        home, tmp = vdir / "download-home", vdir / "download-tmp"
        wheelhouse.mkdir()
        tmp.mkdir()
        prepare_home(home, self.opts.decoys)
        env = sandbox_env(home, tmp)
        ctx = PathContext(
            work=str(vdir),
            home=str(home),
            tmp=str(tmp),
            wheelhouse=str(wheelhouse),
            host_prefix=sys.prefix,
            real_home=os.path.expanduser("~"),
            versions=(version,),
        )

        def pip(for_package: bool) -> list[str]:
            return [self.opts.python, "-m", "pip", "download", "--dest", str(wheelhouse),
                    "--no-cache-dir", "--disable-pip-version-check",
                    *self._index_args(for_package)]  # fmt: skip

        if self.opts.build_backends:
            self.log(f"  prefetching build backends ({len(self.opts.build_backends)}, untraced)")
            # Wheels only: this step is untraced, so it must never run any build code.
            subprocess.run(
                [*pip(False), "--only-binary", ":all:", *self.opts.build_backends],
                cwd=vdir,
                env=env,
                capture_output=True,
                timeout=self.opts.timeout,
            )
        extra = ["--only-binary", ":all:"] if self.opts.only_binary else []
        self.log("  phase download (network on, traced)")
        result = self._run_phase(
            "download",
            [*pip(True), *extra, f"{name}=={version}"],
            vdir / "download.strace",
            env,
            vdir,
            isolate=False,
        )
        if result.returncode != 0 or result.timed_out:
            raise TraceError(
                f"pip download failed for {name}=={version}:\n{result.stderr_tail[-1500:]}"
            )
        return result, ctx

    def run_once(self, name: str, version: str, vdir: Path, index: int) -> dict:
        rdir = vdir / f"run-{index}"
        venv, home, tmp = rdir / "venv", rdir / "home", rdir / "tmp"
        tmp.mkdir(parents=True)
        decoys = prepare_home(home, self.opts.decoys)
        subprocess.run(
            [self.opts.python, "-m", "venv", str(venv)],
            check=True,
            capture_output=True,
            timeout=self.opts.timeout,
        )
        sites = sorted(venv.glob("lib/python*/site-packages"))
        if not sites:
            raise TraceError(f"no site-packages in fresh venv {venv}")
        site = sites[0]
        py = str(venv / "bin" / "python")
        env = sandbox_env(home, tmp, venv)
        ctx = PathContext(
            work=str(rdir),
            home=str(home),
            tmp=str(tmp),
            venv=str(venv),
            site=str(site),
            wheelhouse=str(vdir / "wheelhouse"),
            real_home=os.path.expanduser("~"),
            versions=(version,),
        )

        phases: dict[str, PhaseResult] = {}
        self.log(f"  run {index}: phase install (network off)")
        phases["install"] = self._run_phase(
            "install",
            [
                py,
                "-m",
                "pip",
                "install",
                "--no-index",
                "--find-links",
                str(vdir / "wheelhouse"),
                "--no-cache-dir",
                "--disable-pip-version-check",
                f"{name}=={version}",
            ],
            rdir / "install.strace",
            env,
            rdir,
            isolate=True,
        )

        # Inventory: -I -S so no .pth file (i.e. no package code) runs untraced.
        inv_cmd = [py, "-I", "-S", "-c", INVENTORY_SCRIPT, str(site)]
        if self.prefix:
            inv_cmd = [*self.prefix, *inv_cmd]
        inv = subprocess.run(inv_cmd, capture_output=True, text=True, env=env, timeout=120)
        inventory_data = (
            json.loads(inv.stdout)
            if inv.returncode == 0 and inv.stdout
            else {"site": str(site), "dists": []}
        )
        (rdir / "inventory.json").write_text(json.dumps(inventory_data, indent=1))
        inventory = Inventory.from_dict(inventory_data)

        dist = inventory.get(name)
        modules = dist.import_names(str(site)) if dist else []
        import_results: dict = {}
        if phases["install"].returncode == 0 and modules:
            self.log(f"  run {index}: phase import {modules} (network off)")
            phases["import"] = self._run_phase(
                "import",
                [py, "-c", IMPORT_DRIVER, json.dumps(modules)],
                rdir / "import.strace",
                env,
                rdir,
                isolate=True,
            )
            out = phases["import"].stdout_tail
            if IMPORT_RESULTS_MARKER in out:
                tail = out.rsplit(IMPORT_RESULTS_MARKER, 1)[1].strip().splitlines()[0]
                import_results = json.loads(tail)
            else:
                import_results = {"_driver": "exited before reporting (killed, os._exit, or crash)"}
        elif phases["install"].returncode != 0:
            self.log(f"  run {index}: install failed; skipping import")

        meta = {
            "run": index,
            "package": name,
            "version": version,
            "paths": ctx.to_dict(),
            "phases": {k: asdict(v) for k, v in phases.items()},
            "import_modules": modules,
            "import_results": import_results,
            "network_isolated": all(p.network_isolated for p in phases.values()),
            "decoys": decoys,
            "environment": environment_info(),
        }
        (rdir / "meta.json").write_text(json.dumps(meta, indent=1))
        # Free disk: the venv is no longer needed once traced and inventoried.
        shutil.rmtree(venv, ignore_errors=True)
        return meta

    def trace_version(self, name: str, version: str) -> Path:
        vdir = self._prepare_version_dir(name, version)
        self.log(f"tracing {name}=={version} -> {vdir}")
        dl, dl_ctx = self.download(name, version, vdir)
        version_info = {
            "package": name,
            "version": version,
            "verdelta": __version__,
            "created": datetime.now(UTC).isoformat(timespec="seconds"),
            "runs": self.opts.runs,
            "options": {
                "timeout": self.opts.timeout,
                "decoys": self.opts.decoys,
                "isolate_network": self.opts.isolate_network,
                "only_binary": self.opts.only_binary,
                "no_index": self.opts.no_index,
                "find_links": self.opts.find_links,
                "index_url": self.opts.index_url,
            },
            "download": {"result": asdict(dl), "paths": dl_ctx.to_dict()},
            "environment": environment_info(),
        }
        (vdir / "version.json").write_text(json.dumps(version_info, indent=1))
        for i in range(1, self.opts.runs + 1):
            self.run_once(name, version, vdir, i)
        return vdir

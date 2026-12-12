"""Safety rails for running untrusted package code.

verdelta *executes* the packages it analyses. These checks make sure that only
happens where it is meant to (SRS NFR-01..03):

* Linux, inside a virtual machine -- refuse otherwise unless the user passes
  ``--unsafe-allow-host``;
* strace available;
* network blocked while package code runs, using an unprivileged network
  namespace (``unshare --user --net``);
* a throwaway HOME per run, so no real credentials or personal files are
  reachable through ``~``. Optionally seeded with *decoy* credentials that
  expose packages hunting for secrets (SRS FR-22).
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

DECOY_MARKER = "VERDELTA-DECOY-NOT-A-REAL-SECRET"

# Relative to the sandbox HOME. Contents are obviously fake and carry the marker.
DECOY_FILES: dict[str, str] = {
    ".aws/credentials": (
        "[default]\naws_access_key_id = AKIAVERDELTADECOY000\n"
        f"aws_secret_access_key = {DECOY_MARKER}\n"
    ),
    ".ssh/id_rsa": (
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{DECOY_MARKER}\n-----END OPENSSH PRIVATE KEY-----\n"
    ),
    ".ssh/id_ed25519": (
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{DECOY_MARKER}\n-----END OPENSSH PRIVATE KEY-----\n"
    ),
    ".pypirc": f"[pypi]\nusername = __token__\npassword = pypi-{DECOY_MARKER}\n",
    ".netrc": f"machine example.invalid login decoy password {DECOY_MARKER}\n",
    ".git-credentials": f"https://decoy:{DECOY_MARKER}@example.invalid\n",
    ".docker/config.json": f'{{"auths": {{"example.invalid": {{"auth": "{DECOY_MARKER}"}}}}}}\n',
    ".config/gcloud/application_default_credentials.json": (
        f'{{"type": "authorized_user", "client_secret": "{DECOY_MARKER}"}}\n'
    ),
    ".kube/config": f"apiVersion: v1\nkind: Config\n# {DECOY_MARKER}\n",
    ".env": f"SECRET_KEY={DECOY_MARKER}\n",
}

# Ordinary files a real home has, so "appends to ~/.bashrc" is observable.
BASE_HOME_FILES: dict[str, str] = {
    ".bashrc": "# verdelta sandbox home\n",
    ".profile": "# verdelta sandbox home\n",
}

_VM_KEYWORDS = (
    "qemu",
    "kvm",
    "vmware",
    "virtualbox",
    "innotek",
    "parallels",
    "xen",
    "hyper-v",
    "utm",
    "bochs",
    "bhyve",
    "apple virtualization",
)


class SandboxError(RuntimeError):
    """Raised when the environment is not safe to run untrusted code in."""


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    required: bool = True


def prepare_home(home: Path, decoys: bool) -> list[str]:
    """Create a fresh sandbox HOME. Returns decoy paths as normalized ``$HOME/...``."""
    home.mkdir(parents=True, exist_ok=True)
    files = dict(BASE_HOME_FILES)
    if decoys:
        files.update(DECOY_FILES)
    for rel, content in files.items():
        p = home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        if rel.startswith(".ssh/"):
            p.chmod(0o600)
    for sub in (".config", ".cache", ".local/share"):
        (home / sub).mkdir(parents=True, exist_ok=True)
    return sorted(f"$HOME/{rel}" for rel in DECOY_FILES) if decoys else []


def detect_vm() -> str | None:
    """Best-effort: the name of the hypervisor we run under, or None."""
    if shutil.which("systemd-detect-virt"):
        try:
            out = subprocess.run(
                ["systemd-detect-virt", "--vm"], capture_output=True, text=True, timeout=5
            )
            name = out.stdout.strip()
            if out.returncode == 0 and name and name != "none":
                return name
        except (OSError, subprocess.SubprocessError):
            pass
    for f in ("sys_vendor", "product_name", "board_vendor"):
        try:
            text = Path(f"/sys/class/dmi/id/{f}").read_text().strip().lower()
        except OSError:
            continue
        for kw in _VM_KEYWORDS:
            if kw in text:
                return text
    try:
        if " hypervisor" in Path("/proc/cpuinfo").read_text():
            return "hypervisor (cpuinfo flag)"
    except OSError:
        pass
    return None


def isolation_prefix() -> list[str] | None:
    """Command prefix that runs a program with no network, or None if unavailable.

    Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor; in a
    disposable analysis VM, enable them with:
        sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    """
    if not shutil.which("unshare"):
        return None
    for mapping in ("--map-current-user", "--map-root-user"):
        prefix = ["unshare", "--user", mapping, "--net", "--"]
        try:
            res = subprocess.run([*prefix, "true"], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            continue
        if res.returncode == 0:
            return prefix
    return None


def strace_version() -> str | None:
    if not shutil.which("strace"):
        return None
    try:
        out = subprocess.run(["strace", "-V"], capture_output=True, text=True, timeout=5)
        return out.stdout.splitlines()[0] if out.stdout else "strace (unknown version)"
    except (OSError, subprocess.SubprocessError):
        return None


def environment_checks() -> list[Check]:
    checks = []
    is_linux = platform.system() == "Linux"
    checks.append(Check("linux", is_linux, f"{platform.system()} {platform.release()}"))
    sv = strace_version() if is_linux else None
    checks.append(Check("strace", sv is not None, sv or "install with: sudo apt install strace"))
    vm = detect_vm() if is_linux else None
    checks.append(
        Check("virtual machine", vm is not None, vm or "not detected (refusing without override)")
    )
    iso = isolation_prefix() if is_linux else None
    checks.append(
        Check(
            "network isolation",
            iso is not None,
            " ".join(iso[:4])
            if iso
            else "unprivileged user namespaces unavailable; see docs/vm-setup.md",
            required=False,
        )
    )
    try:
        import ensurepip  # noqa: F401

        venv_ok = True
    except ImportError:
        venv_ok = False
    checks.append(
        Check(
            "python venv",
            venv_ok,
            "ok" if venv_ok else "install with: sudo apt install python3-venv",
        )
    )
    checks.append(
        Check(
            "not root",
            os.geteuid() != 0 if hasattr(os, "geteuid") else True,
            "run as an ordinary user",
            required=False,
        )
    )
    return checks


def ensure_safe(
    unsafe_allow_host: bool, isolate_network: bool
) -> tuple[str | None, list[str] | None]:
    """Raise SandboxError unless it is acceptable to run package code here.

    Returns (vm_name, isolation_prefix).
    """
    if platform.system() != "Linux":
        raise SandboxError(
            "tracing needs Linux with strace; run verdelta inside the analysis VM "
            "(offline commands like 'analyze', 'static' and 'rules' work anywhere)"
        )
    if strace_version() is None:
        raise SandboxError("strace not found; install it with: sudo apt install strace")
    vm = detect_vm()
    if vm is None and not unsafe_allow_host:
        raise SandboxError(
            "no virtual machine detected. verdelta runs untrusted package code and must run "
            "inside a disposable VM. Pass --unsafe-allow-host only if you know this machine "
            "is disposable."
        )
    prefix = isolation_prefix() if isolate_network else None
    if isolate_network and prefix is None:
        raise SandboxError(
            "cannot block the network: unprivileged user namespaces are unavailable. "
            "Enable them in the VM (see docs/vm-setup.md) or pass --allow-network "
            "to run with the network up (results then record network_isolated=false)."
        )
    return vm, prefix

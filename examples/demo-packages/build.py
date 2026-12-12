"""Build the vd-demo artifacts with the standard library only (no package code runs).

1.0 -> wheel (vd_demo-1.0-py3-none-any.whl)
2.0 -> sdist (vd-demo-2.0.tar.gz)
"""

import base64
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

HERE = Path(__file__).parent
DIST = HERE / "dist"


def build_wheel(src: Path, name: str, version: str) -> Path:
    dist_info = f"{name.replace('-', '_')}-{version}.dist-info"
    files: dict[str, bytes] = {}
    for p in sorted((src / "vd_demo").rglob("*.py")):
        files[p.relative_to(src).as_posix()] = p.read_bytes()
    files[f"{dist_info}/METADATA"] = (
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode()
    )
    files[f"{dist_info}/WHEEL"] = (
        b"Wheel-Version: 1.0\nGenerator: verdelta-demo\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    )
    files[f"{dist_info}/top_level.txt"] = b"vd_demo\n"
    record = []
    for path, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        record.append(f"{path},sha256={digest},{len(data)}")
    record.append(f"{dist_info}/RECORD,,")
    files[f"{dist_info}/RECORD"] = ("\n".join(record) + "\n").encode()
    out = DIST / f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in files.items():
            zf.writestr(path, data)
    return out


def build_sdist(src: Path, name: str, version: str) -> Path:
    root = f"{name}-{version}"
    out = DIST / f"{root}.tar.gz"
    pkg_info = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode()
    pyproject = b'[build-system]\nrequires = ["setuptools>=61"]\nbuild-backend = "setuptools.build_meta"\n'
    with tarfile.open(out, "w:gz") as tf:
        def add(arcname: str, data: bytes) -> None:
            ti = tarfile.TarInfo(f"{root}/{arcname}")
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))

        add("PKG-INFO", pkg_info)
        add("pyproject.toml", pyproject)
        for p in sorted(src.rglob("*.py")):
            add(p.relative_to(src).as_posix(), p.read_bytes())
    return out


if __name__ == "__main__":
    DIST.mkdir(exist_ok=True)
    print(build_wheel(HERE / "vd-demo-1.0", "vd-demo", "1.0"))
    print(build_sdist(HERE / "vd-demo-2.0", "vd-demo", "2.0"))

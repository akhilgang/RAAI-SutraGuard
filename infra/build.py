"""Build build/lambda.zip: one package for all five functions (arm64, Python 3.12).

Dependencies come from uv.lock (``uv export``), installed for linux/aarch64 as binary wheels
only, so the build works the same on Windows, macOS and Linux with no Docker. boto3 and
botocore are left out: the Lambda runtime provides them.

The zip is deterministic (sorted entries, fixed timestamps), so an unchanged build produces
an unchanged hash and Terraform doesn't redeploy the functions.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
PKG = BUILD / "pkg"
ZIP = BUILD / "lambda.zip"
RUNTIME_PROVIDED = {"boto3", "botocore", "s3transfer", "jmespath"}
SOURCES = ["sutraguard", "gateway", "demo_agent", "policies"]
FILES = ["docs/raai_control_map.yaml", "evals/results/results.json"]
SKIP_DIRS = {"__pycache__", "tests", "test"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".pyi"}
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def _uv_cmd() -> list[str]:
    """uv on PATH, else ``python -m uv`` from this interpreter or the system one."""
    if exe := shutil.which("uv"):
        return [exe]
    for py in (sys.executable, shutil.which("python") or "", shutil.which("python3") or ""):
        if (
            py
            and subprocess.run([py, "-m", "uv", "--version"], capture_output=True).returncode == 0
        ):
            return [py, "-m", "uv"]
    raise SystemExit("uv not found: install it with `python -m pip install uv`")


def uv(*args: str) -> str:
    res = subprocess.run([*_uv_cmd(), *args], cwd=ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        raise SystemExit(f"uv {args[0]} failed:\n{res.stderr}")
    return res.stdout


def requirements() -> list[str]:
    out = uv(
        "export",
        "--no-dev",
        "--extra",
        "agent",
        "--extra",
        "aws",
        "--no-hashes",
        "--format",
        "requirements-txt",
        "--no-emit-project",
    )
    reqs = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-")):
            continue
        name = line.split("==")[0].split(";")[0].strip().lower()
        if name not in RUNTIME_PROVIDED:
            reqs.append(line)
    return reqs


def build() -> Path:
    if PKG.exists():
        shutil.rmtree(PKG)
    PKG.mkdir(parents=True)
    req_file = BUILD / "requirements.txt"
    req_file.write_text("\n".join(requirements()) + "\n", encoding="utf-8")
    uv(
        "pip",
        "install",
        "--target",
        str(PKG),
        "--python-platform",
        "aarch64-manylinux_2_28",
        "--python-version",
        "3.12",
        "--only-binary",
        ":all:",
        "--no-deps",
        "--requirement",
        str(req_file),
    )
    for src in SOURCES:
        shutil.copytree(
            ROOT / src, PKG / src, ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
        )
    for f in FILES:
        (PKG / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / f, PKG / f)

    entries = sorted(
        p
        for p in PKG.rglob("*")
        if p.is_file()
        and p.suffix not in SKIP_SUFFIXES
        and not SKIP_DIRS & set(p.relative_to(PKG).parts[:-1])
    )
    with zipfile.ZipFile(ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in entries:
            info = zipfile.ZipInfo(p.relative_to(PKG).as_posix(), FIXED_TIME)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, p.read_bytes())
    digest = hashlib.sha256(ZIP.read_bytes()).hexdigest()[:16]
    size = ZIP.stat().st_size / 1e6
    unzipped = sum(p.stat().st_size for p in entries) / 1e6
    print(
        f"built {ZIP.relative_to(ROOT)}: {size:.1f} MB zipped, {unzipped:.1f} MB unzipped,"
        f" {len(entries)} files, sha256 {digest}"
    )
    if unzipped > 250:
        raise SystemExit("over Lambda's 250 MB unzipped limit")
    return ZIP


if __name__ == "__main__":
    build()

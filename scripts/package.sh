#!/bin/sh
# Build a clean, verifiable release bundle of the project.
#
#   sh scripts/package.sh            -> release/verdelta-<version>.zip
#
# The bundle contains the source tree (no caches, venvs, git data or generated
# samples), an installable wheel and sdist, and SHA256SUMS for all of them.
# Before zipping, it proves the bundle works: installs the wheel into a fresh
# venv, then runs the test suite and rule self-tests against it.
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd)
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -1)
NAME="verdelta-$VERSION"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "==> copying source tree ($NAME)"
mkdir -p "$WORK/$NAME"
# Copy only what belongs in the project. Directories whose name contains a
# space (e.g. "pypi-behavior-diff 2", left by unzipping an archive in place)
# and nested copies of the project are skipped.
rsync -a \
  --exclude '.git/' --exclude '.venv/' --exclude 'venv/' \
  --exclude '__pycache__/' --exclude '*.py[cod]' \
  --exclude '.pytest_cache/' --exclude '.ruff_cache/' --exclude '.mypy_cache/' \
  --exclude '.DS_Store' --exclude '.idea/' --exclude '.vscode/' \
  --exclude 'dist/' --exclude 'build/' --exclude '*.egg-info/' \
  --exclude 'release/' --exclude 'verdelta-out/' --exclude '*.zip' \
  --exclude 'report.json' --exclude 'report.md' --exclude 'eval-results.json' \
  --exclude '/pypi-behavior-diff*/' \
  "$ROOT/" "$WORK/$NAME/"

echo "==> building wheel and sdist"
mkdir -p "$WORK/$NAME/dist"
uv build --quiet --out-dir "$WORK/$NAME/dist" "$WORK/$NAME"

echo "==> verifying: install wheel into a fresh venv, run tests"
uv venv --quiet "$WORK/venv"
uv pip install --quiet --python "$WORK/venv/bin/python" "$WORK/$NAME"/dist/*.whl pytest
(
  cd "$WORK/$NAME"
  # -p no:cacheprovider keeps .pytest_cache out of the bundle
  "$WORK/venv/bin/python" -m pytest -q -p no:cacheprovider tests
  "$WORK/venv/bin/verdelta" rules test
)
find "$WORK/$NAME" -name '__pycache__' -type d -prune -exec rm -rf {} +

echo "==> checksums"
(cd "$WORK/$NAME" && find . -type f ! -name SHA256SUMS | sort | xargs shasum -a 256 > SHA256SUMS)

mkdir -p "$ROOT/release"
OUT="$ROOT/release/$NAME.zip"
rm -f "$OUT"
(cd "$WORK" && zip -qr "$OUT" "$NAME")
echo "==> wrote $OUT ($(unzip -l "$OUT" | tail -1 | awk '{print $2}') files)"

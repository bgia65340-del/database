"""Clean ZIP packager producing DATABASE-CLOUD-PRO-V1.0.zip (Section XXIII).

Excludes ephemeral/dev/cache/secret files (.env, __pycache__, .pytest_cache, local_data, *.db, *.sqlite).
"""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_ZIP = ROOT.parent / "DATABASE-CLOUD-PRO-V1.0.zip"

EXCLUDE_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    "local_data",
    ".venv",
    "venv",
    ".mypy_cache",
    ".ruff_cache",
}
EXCLUDE_FILES = {".env", ".DS_Store", "Thumbs.db"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".sqlite", ".sqlite3", ".db", ".log"}


def build_zip() -> None:
    if OUT_ZIP.exists():
        OUT_ZIP.unlink()

    count = 0
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(ROOT)
            if any(part in EXCLUDE_DIRS for part in rel.parts):
                continue
            if path.name in EXCLUDE_FILES or path.suffix.lower() in EXCLUDE_SUFFIXES:
                continue
            arcname = f"DATABASE-CLOUD-PRO-V1.0/{rel.as_posix()}"
            zf.write(path, arcname=arcname)
            count += 1

    size_kb = round(OUT_ZIP.stat().st_size / 1024, 2)
    print(f"Created {OUT_ZIP} ({count} files, {size_kb} KB)")


if __name__ == "__main__":
    build_zip()

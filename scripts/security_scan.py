"""Automated static secret scanner & dependency hygiene checker (Section XVI.10)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent.parent

SECRET_PATTERNS = [
    ("Hardcoded Bearer JWT", re.compile(r"eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}")),
    ("Hardcoded Telegram Bot Token", re.compile(r"\b[0-9]{8,11}:[A-Za-z0-9_\-]{30,}\b")),
    ("Hardcoded AWS/R2 Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Hardcoded Live Datarin Token", re.compile(r"db_live_[A-Za-z0-9_\-]{30,}")),
    ("Unsafe eval/exec call", re.compile(r"\b(eval|exec)\s*\(")),
    ("Unsafe shell=True subprocess", re.compile(r"shell\s*=\s*True")),
]

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "local_data", ".venv", "venv"}


def scan_repository() -> Dict[str, object]:
    findings: List[Dict[str, object]] = []
    files_scanned = 0

    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in {".py", ".js", ".html", ".css", ".sql", ".yaml", ".yml", ".md", ".txt", ".example"}:
            continue
        if path.name == "security_scan.py" or "tests" in path.parts:
            continue

        files_scanned += 1
        text = path.read_text(encoding="utf-8", errors="ignore")
        rel = str(path.relative_to(ROOT)).replace("\\", "/")

        for label, rx in SECRET_PATTERNS:
            for m in rx.finditer(text):
                snippet = m.group(0)
                if "CHANGE_ME" in snippet or "EXAMPLE" in snippet or "YOUR_" in snippet:
                    continue
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append({"file": rel, "line": line_no, "rule": label})

    # Verify .env not present & no backend .py inside static
    env_exists = (ROOT / ".env").exists()
    static_py = [str(p.relative_to(ROOT)) for p in (ROOT / "app" / "static").rglob("*.py")]

    # Check pinned requirements
    reqs = [
        line.strip()
        for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    unpinned = [r for r in reqs if ">=" not in r and "==" not in r]

    return {
        "files_scanned": files_scanned,
        "secret_and_code_findings": findings,
        "env_file_present": env_exists,
        "python_in_static": static_py,
        "requirements_count": len(reqs),
        "unpinned_requirements": unpinned,
        "passed": len(findings) == 0 and not env_exists and len(static_py) == 0 and len(unpinned) == 0,
    }


if __name__ == "__main__":
    report = scan_repository()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    sys.exit(0 if report["passed"] else 1)

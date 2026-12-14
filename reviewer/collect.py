"""Find which files to review: from a git diff (CI) or explicit paths (local)."""

import subprocess
from pathlib import Path


def changed_files(base: str, head: str = "HEAD") -> list[str]:
    out = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base}...{head}"],
        capture_output=True, text=True, check=True,
    ).stdout
    return [f for f in out.splitlines() if f]


def diff_text(base: str, head: str = "HEAD") -> str:
    return subprocess.run(["git", "diff", "-U5", f"{base}...{head}"], capture_output=True, text=True, check=True).stdout


def expand(paths: list[str]) -> list[str]:
    files = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            files += [str(f) for f in sorted(path.rglob("*")) if f.is_file() and ".git/" not in str(f)]
        elif path.is_file():
            files.append(str(path))
    return files

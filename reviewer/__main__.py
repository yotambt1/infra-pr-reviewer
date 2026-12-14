"""infra-pr-reviewer CLI.

  python -m reviewer --base origin/main            # review a branch's changes (CI)
  python -m reviewer --paths k8s/ Dockerfile       # review files directly
"""

import argparse
import sys
from pathlib import Path

from . import checks, collect, llm, report
from .model import SEVERITY_ORDER


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="reviewer")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--base", help="git ref to diff against (e.g. origin/main)")
    src.add_argument("--paths", nargs="+", help="files or directories to review")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("-o", "--output")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="critical")
    args = ap.parse_args(argv)

    if args.base:
        files, diff = collect.changed_files(args.base, args.head), collect.diff_text(args.base, args.head)
    else:
        files = collect.expand(args.paths)
        diff = "\n".join(f"--- {f}\n{Path(f).read_text(errors='replace')}" for f in files)

    findings, reviewed = [], 0
    for f in files:
        text = Path(f).read_text(errors="replace")
        if checks.kind_of(f, text):
            reviewed += 1
            findings += checks.run(f, text)

    findings, summary, engine = llm.review(diff, findings) if reviewed else (findings, llm.offline_summary([]), "rules-only")
    render = report.to_markdown if args.format == "md" else report.to_json
    text = render(findings, summary, engine, reviewed)
    if args.output:
        Path(args.output).write_text(text)
    else:
        print(text)

    if args.fail_on != "never":
        limit = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

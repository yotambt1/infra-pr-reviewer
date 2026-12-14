"""Eval the rule engine against labelled cases: precision and recall per rule.

Each case in evals/cases/<name>/ has files to review and expected.yaml listing the rule
IDs that must fire. Clean cases expect []. A rule firing that isn't expected is a false
positive; an expected rule that doesn't fire is a false negative.

  python -m evals.run            # table + exit 1 if below the gates
"""

import sys
from collections import Counter
from pathlib import Path

import yaml

from reviewer import checks

CASES = Path(__file__).parent / "cases"
MIN_RECALL, MIN_PRECISION = 0.95, 0.95


def run_case(case: Path) -> set[str]:
    fired = set()
    for f in sorted(case.rglob("*")):
        if f.is_file() and f.name != "expected.yaml":
            rel = str(f.relative_to(case))
            fired |= {x.rule for x in checks.run(rel, f.read_text())}
    return fired


def main() -> int:
    tp, fp, fn = Counter(), Counter(), Counter()
    rows = []
    for case in sorted(p for p in CASES.iterdir() if p.is_dir()):
        expected = set(yaml.safe_load((case / "expected.yaml").read_text())["expect"])
        fired = run_case(case)
        for r in fired & expected:
            tp[r] += 1
        for r in fired - expected:
            fp[r] += 1
        for r in expected - fired:
            fn[r] += 1
        status = "ok" if fired == expected else "MISMATCH"
        rows.append((case.name, status, sorted(expected - fired), sorted(fired - expected)))

    print(f"{'case':32} {'result':9} missed / unexpected")
    for name, status, missed, extra in rows:
        print(f"{name:32} {status:9} {missed or ''} {extra or ''}")
    T, P, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    precision = T / (T + P) if T + P else 1.0
    recall = T / (T + N) if T + N else 1.0
    print(f"\n{len(rows)} cases, {len(set(tp) | set(fn))} rules exercised")
    print(f"precision {precision:.1%}  (gate {MIN_PRECISION:.0%})   recall {recall:.1%}  (gate {MIN_RECALL:.0%})")
    return 0 if precision >= MIN_PRECISION and recall >= MIN_RECALL else 1


if __name__ == "__main__":
    sys.exit(main())

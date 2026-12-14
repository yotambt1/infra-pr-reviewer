"""Claude's part of the review.

Rules find issues deterministically; the model then:
  1. explains each finding in the context of *this* diff, with a concrete fix,
  2. flags risks the rules can't see (e.g. a removed PDB, a replica count dropped to 1,
     a migration that deletes data), marked source="ai",
  3. writes a short summary for the PR.
Without ANTHROPIC_API_KEY (or on any LLM error) the review falls back to the rules alone.
"""

import json
import os
import re

from .model import Finding

MODEL = os.getenv("REVIEWER_MODEL", "claude-sonnet-5-5")
MAX_DIFF_CHARS = 60_000

SYSTEM = """You are a senior platform engineer reviewing an infrastructure pull request
(Kubernetes, Terraform, Dockerfiles, GitHub Actions). You get the diff and the findings of a
static rule engine.

Do three things:
1. For each rule finding (by index), write a 1-2 sentence explanation of the concrete risk
   *in this change*, and a fix as a small code snippet when possible.
2. Add up to 5 additional issues the rules could not catch: risky changes in behavior,
   capacity, availability, cost or data safety. Only report issues you can point to in the
   diff (give file and line). Do not repeat rule findings. Severity: critical|high|medium|low.
3. A 2-3 sentence summary and a verdict: approve | comment | request_changes.

Be precise and calm. No generic advice that isn't tied to a line in the diff.
Reply with JSON only:
{"summary": "...", "verdict": "...",
 "explanations": [{"index": 0, "explanation": "...", "fix": "..."}],
 "additional": [{"file": "...", "line": 1, "severity": "...", "title": "...", "explanation": "...", "fix": "..."}]}"""


def _parse(text: str) -> dict:
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        raise ValueError("no JSON in model reply")
    return json.loads(m.group(0))


def offline_summary(findings: list[Finding]) -> dict:
    worst = min((f.severity for f in findings), key=lambda s: ["critical", "high", "medium", "low"].index(s), default=None)
    verdict = "request_changes" if worst in ("critical", "high") else ("comment" if findings else "approve")
    if not findings:
        summary = "No issues found by the rule engine."
    else:
        summary = f"{len(findings)} issue(s) found by the rule engine; the most severe is {worst}."
    return {"summary": summary, "verdict": verdict}


def review(diff: str, findings: list[Finding]) -> tuple[list[Finding], dict, str]:
    """Returns (findings incl. AI ones, {summary, verdict}, engine)."""
    if not os.getenv("ANTHROPIC_API_KEY"):
        return findings, offline_summary(findings), "rules-only"
    payload = {
        "diff": diff[:MAX_DIFF_CHARS],
        "diff_truncated": len(diff) > MAX_DIFF_CHARS,
        "rule_findings": [
            {"index": i, "rule": f.rule, "severity": f.severity, "file": f.file, "line": f.line, "message": f.message}
            for i, f in enumerate(findings)
        ],
    }
    try:
        import anthropic

        msg = anthropic.Anthropic().messages.create(
            model=MODEL,
            max_tokens=3000,
            system=SYSTEM,
            messages=[{"role": "user", "content": json.dumps(payload)}],
        )
        data = _parse("".join(b.text for b in msg.content if getattr(b, "type", "") == "text"))
    except Exception as exc:  # noqa: BLE001  the review must still be posted
        summary = offline_summary(findings)
        summary["llm_error"] = str(exc)[:200]
        return findings, summary, "rules-only"

    for e in data.get("explanations", []):
        i = e.get("index")
        if isinstance(i, int) and 0 <= i < len(findings):
            findings[i].explanation = e.get("explanation", "")
            if e.get("fix"):
                findings[i].fix = e["fix"]
    for a in data.get("additional", [])[:5]:
        if a.get("severity") not in ("critical", "high", "medium", "low"):
            continue
        findings.append(Finding(
            rule="AI_REVIEW", severity=a["severity"], file=a.get("file", "?"), line=int(a.get("line") or 1),
            message=a.get("title", ""), fix=a.get("fix", ""), source="ai", explanation=a.get("explanation", ""),
        ))
    summary = {"summary": data.get("summary", ""), "verdict": data.get("verdict", "comment")}
    return findings, summary, MODEL

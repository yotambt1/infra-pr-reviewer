import json

from .model import SEVERITY_ORDER, Finding

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
VERDICT = {"approve": "✅ Looks good", "comment": "💬 Worth a look", "request_changes": "⛔ Changes requested"}
MARKER = "<!-- infra-pr-reviewer -->"   # lets the action update its own comment instead of adding new ones


def to_markdown(findings: list[Finding], summary: dict, engine: str, files_reviewed: int) -> str:
    findings = sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}
    head = " · ".join(f"{ICON[s]} {n} {s}" for s, n in counts.items() if n) or "no findings"
    lines = [
        MARKER,
        "## Infra review",
        "",
        f"**{VERDICT.get(summary.get('verdict'), summary.get('verdict'))}**: {summary.get('summary', '')}",
        "",
        f"{head} · {files_reviewed} infra file(s) reviewed · engine: `{engine}`",
    ]
    if findings:
        lines += ["", "| | Rule | Where | Issue |", "|---|---|---|---|"]
        for f in findings:
            who = "🤖 " if f.source == "ai" else ""
            lines.append(f"| {ICON[f.severity]} | `{f.rule}` | `{f.file}:{f.line}` | {who}{f.message} |")
        lines += ["", "<details><summary>Explanations and fixes</summary>", ""]
        for f in findings:
            lines += [f"#### {ICON[f.severity]} `{f.file}:{f.line}`: {f.message}"]
            if f.explanation:
                lines.append(f.explanation)
            lines += ["", f"**Fix:** {f.fix}" if "\n" not in f.fix else f"**Fix:**\n```\n{f.fix}\n```", ""]
        lines.append("</details>")
    if summary.get("llm_error"):
        lines += ["", f"<sub>AI review unavailable ({summary['llm_error'][:80]}); showing rule findings only.</sub>"]
    lines += ["", "<sub>🤖 = found by the AI reviewer; everything else is a deterministic rule.</sub>"]
    return "\n".join(lines) + "\n"


def to_json(findings: list[Finding], summary: dict, engine: str, files_reviewed: int) -> str:
    return json.dumps({"engine": engine, "files_reviewed": files_reviewed, **summary,
                       "findings": [f.to_dict() for f in findings]}, indent=2)

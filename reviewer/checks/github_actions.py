import re

import yaml

from ..model import Finding, line_of

# ${{ github.event.* }} fields an outsider controls: dangerous inside `run:` (script injection)
UNTRUSTED = re.compile(
    r"\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|"
    r"comment\.body|review\.body|head_commit\.message|pull_request\.head\.ref|pages\.\*\.page_name)[^}]*\}\}"
)


def check(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        wf = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        return [Finding("INVALID_YAML", "high", path, (mark.line + 1) if mark else 1,
                        f"the workflow is not valid YAML ({getattr(exc, 'problem', 'parse error')})",
                        "Fix the syntax. A common cause is an unquoted ': ' inside a value; quote it or use a block scalar (|).")]
    on = wf.get(True, wf.get("on")) or {}  # YAML 1.1 parses `on:` as True
    triggers = on if isinstance(on, (dict, list)) else [on]

    # Only `run:` scripts and github-script `script:` are injectable; passing the value
    # through `env:` (the safe pattern) must not be flagged.
    for job in (wf.get("jobs") or {}).values():
        for step in (job or {}).get("steps") or []:
            if not isinstance(step, dict):
                continue
            for code in (step.get("run"), (step.get("with") or {}).get("script")):
                for m in UNTRUSTED.finditer(code or ""):
                    out.append(Finding("GHA_SCRIPT_INJECTION", "critical", path, line_of(text, m.group(0)),
                                       f"untrusted input {m.group(0)} is expanded inside a script",
                                       "Pass it through an env var (env: TITLE: ${{ ... }}) and use \"$TITLE\" in the script."))
    if "pull_request_target" in triggers and re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)", text):
        out.append(Finding("GHA_PRT_CHECKOUT", "critical", path, line_of(text, "pull_request_target"),
                           "pull_request_target checks out the PR's code: forks can run code with repo secrets",
                           "Use pull_request instead, or never check out / run PR code in a pull_request_target job."))
    perms = wf.get("permissions")
    if perms == "write-all" or (isinstance(perms, dict) and all(v == "write" for v in perms.values()) and len(perms) > 3):
        out.append(Finding("GHA_WRITE_ALL", "high", path, line_of(text, "permissions"),
                           "workflow token has write access to everything",
                           "Default to permissions: contents: read and grant writes per job."))
    elif perms is None and not any(isinstance(j, dict) and "permissions" in j for j in (wf.get("jobs") or {}).values()):
        out.append(Finding("GHA_NO_PERMISSIONS", "low", path, 1,
                           "no permissions block: the token gets the repo's default (often read/write)",
                           "Add permissions: contents: read at the top and widen per job."))
    for m in re.finditer(r"uses:\s*([\w.-]+/[\w./-]+)@(\S+)", text):
        ref = m.group(2)
        if ref in ("main", "master", "latest", "HEAD"):
            out.append(Finding("GHA_UNPINNED_ACTION", "medium", path, line_of(text, m.group(0)),
                               f"action {m.group(1)} pinned to a moving branch ({ref})",
                               "Pin to a release tag, or a full commit SHA for third-party actions."))
    return out

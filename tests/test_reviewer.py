import json
import subprocess

import pytest

from reviewer import checks, llm, report
from reviewer.__main__ import main
from reviewer.model import Finding


def rules(path, text):
    return {f.rule for f in checks.run(path, text)}


def test_kind_detection():
    assert checks.kind_of("Dockerfile", "") == "dockerfile"
    assert checks.kind_of("infra/main.tf", "") == "terraform"
    assert checks.kind_of(".github/workflows/ci.yml", "on: push") == "github_actions"
    assert checks.kind_of("k8s/app.yaml", "apiVersion: v1\nkind: Service\n") == "kubernetes"
    assert checks.kind_of("chart/templates/d.yaml", "apiVersion: v1\nkind: Pod\nname: {{ .x }}") is None
    assert checks.kind_of("README.md", "kind: Deployment") is None


def test_line_numbers_point_at_the_problem():
    text = "FROM python:3.13-slim\nRUN echo hi\nENV DB_PASSWORD=x\nUSER 1000\n"
    f = [x for x in checks.run("Dockerfile", text) if x.rule == "DOCKER_SECRET"][0]
    assert f.line == 3


def test_safe_env_pattern_is_not_injection():
    wf = """
on: issues
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - env:
          T: ${{ github.event.issue.title }}
        run: echo "$T"
"""
    assert "GHA_SCRIPT_INJECTION" not in rules(".github/workflows/a.yml", wf)


def test_github_script_injection_detected():
    wf = """
on: issue_comment
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@v7
        with:
          script: console.log("${{ github.event.comment.body }}")
"""
    assert "GHA_SCRIPT_INJECTION" in rules(".github/workflows/a.yml", wf)


def test_https_open_to_world_is_fine_but_ssh_is_not():
    tf = 'resource "aws_security_group" "x" {\n ingress {\n from_port = %d\n to_port = %d\n cidr_blocks = ["0.0.0.0/0"]\n }\n}\n'
    assert rules("a.tf", tf % (443, 443)) == set()
    assert rules("a.tf", tf % (22, 22)) == {"TF_OPEN_ADMIN_PORT"}


def test_offline_review_verdicts(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    f = [Finding("X", "high", "a", 1, "m", "fix")]
    assert llm.review("diff", f)[1]["verdict"] == "request_changes"
    assert llm.review("diff", [])[1]["verdict"] == "approve"


def test_llm_output_is_merged(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    reply = {
        "summary": "Replica count drops to 1.", "verdict": "request_changes",
        "explanations": [{"index": 0, "explanation": "Anyone can SSH in.", "fix": "cidr_blocks = [var.vpn_cidr]"}],
        "additional": [{"file": "k8s/app.yaml", "line": 6, "severity": "high", "title": "replicas 3 -> 1",
                        "explanation": "No redundancy during node drains.", "fix": "replicas: 3"},
                       {"file": "x", "line": 1, "severity": "bogus", "title": "ignored"}],
    }

    class FakeMsg:
        content = [type("B", (), {"type": "text", "text": json.dumps(reply)})()]

    class FakeClient:
        def __init__(self, *a, **k):
            self.messages = self

        def create(self, **k):
            return FakeMsg()

    import anthropic
    monkeypatch.setattr(anthropic, "Anthropic", FakeClient)
    findings = [Finding("TF_OPEN_ADMIN_PORT", "critical", "main.tf", 3, "ssh open", "restrict")]
    out, summary, engine = llm.review("diff", findings)
    assert out[0].explanation == "Anyone can SSH in." and out[0].fix.startswith("cidr_blocks")
    assert [f.source for f in out] == ["rule", "ai"]  # invalid severity dropped
    assert summary["verdict"] == "request_changes" and engine == llm.MODEL


def test_llm_failure_falls_back(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    import anthropic

    def boom(*a, **k):
        raise RuntimeError("timeout")
    monkeypatch.setattr(anthropic, "Anthropic", boom)
    _, summary, engine = llm.review("d", [])
    assert engine == "rules-only" and "timeout" in summary["llm_error"]


def test_markdown_has_marker_and_table():
    md = report.to_markdown([Finding("K8S_PRIVILEGED", "critical", "d.yaml", 7, "privileged", "remove it")],
                            {"summary": "s", "verdict": "request_changes"}, "rules-only", 1)
    assert md.startswith(report.MARKER) and "`d.yaml:7`" in md and "Changes requested" in md


def test_cli_on_eval_case_fails_on_critical(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    out = tmp_path / "r.json"
    code = main(["--paths", "evals/cases/tf-insecure", "--format", "json", "-o", str(out)])
    data = json.loads(out.read_text())
    assert code == 1 and data["verdict"] == "request_changes" and data["files_reviewed"] == 1


@pytest.mark.skipif(subprocess.run(["git", "rev-parse"], capture_output=True).returncode != 0, reason="needs git")
def test_cli_git_diff_mode(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    g = lambda *a: subprocess.run(["git", *a], check=True, capture_output=True)  # noqa: E731
    g("init", "-q", "-b", "main")
    g("config", "user.email", "t@t")
    g("config", "user.name", "t")
    (tmp_path / "README.md").write_text("x")
    g("add", "-A")
    g("commit", "-qm", "base")
    g("checkout", "-qb", "feature")
    (tmp_path / "Dockerfile").write_text("FROM python:3.13-slim\nCMD [\"python\"]\n")
    g("add", "-A")
    g("commit", "-qm", "add dockerfile")
    out = tmp_path / "r.json"
    assert main(["--base", "main", "--format", "json", "-o", str(out), "--fail-on", "high"]) == 1
    assert [f["rule"] for f in json.loads(out.read_text())["findings"]] == ["DOCKER_ROOT_USER"]


def test_container_findings_point_at_the_container():
    text = open("evals/cases/k8s-insecure-deployment/deploy.yaml").read()
    container_line = text.splitlines().index("        - name: api") + 1
    f = {x.rule: x.line for x in checks.run("deploy.yaml", text)}
    assert f["K8S_NO_RESOURCES"] == container_line and f["K8S_RUN_AS_ROOT"] == container_line

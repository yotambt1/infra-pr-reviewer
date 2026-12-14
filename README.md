# infra-pr-reviewer

[![CI](https://github.com/yotambt1/infra-pr-reviewer/actions/workflows/ci.yml/badge.svg)](https://github.com/yotambt1/infra-pr-reviewer/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue)

A GitHub Action that reviews **infrastructure changes** in pull requests (Kubernetes manifests, Terraform, Dockerfiles and GitHub Actions workflows) and comments on the PR with what's risky and how to fix it.

It combines two reviewers:
- **Deterministic rules** for the well-known problems: a privileged container, SSH open to `0.0.0.0/0`, secrets baked into images, script injection in workflows. They're fast and predictable, and they're measured against a labelled eval set.
- **Claude**, which explains each finding *in the context of this diff* with a concrete fix, and catches what rules can't: a replica count dropped to 1, a removed PodDisruptionBudget, a change that deletes data. Its findings are marked 🤖 so it's always clear what's a rule and what's a model opinion.

Without an API key, or if the model call fails, the review runs on rules alone and still posts.

```mermaid
flowchart LR
  PR[pull request] --> D[git diff base...head]
  D --> K[detect file type]
  K --> R[rules<br/>k8s · terraform · docker · gha]
  R --> L{API key?}
  L -->|yes| C[Claude: explain + fix<br/>+ extra findings]
  L -->|no| O[rules only]
  C & O --> M[PR comment<br/>updated in place]
  M --> G[check fails at chosen severity]
```

## Use it

```yaml
# .github/workflows/infra-review.yml
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }
      - uses: yotambt1/infra-pr-reviewer@main
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}   # optional
          fail-on: high                                         # critical | high | medium | low | never
```

Locally:
```bash
pip install -r requirements.txt
python -m reviewer --paths k8s/ Dockerfile infra/     # review files
python -m reviewer --base origin/main                 # review a branch's changes
```

## Rules

| Area | Rules |
|---|---|
| Kubernetes | privileged containers, may run as root, privilege escalation allowed, hostNetwork / hostPID / hostIPC, hostPath volumes, `:latest` / untagged images, missing memory requests/limits, missing readiness probe, secrets as literal env values |
| Dockerfile | unpinned base image, final image runs as root (including switching back to `USER root`), secrets in `ENV`/`ARG`, `ADD <url>`, `curl … \| sh` |
| Terraform | SSH/RDP or all ports open to `0.0.0.0/0` (HTTPS to the world is fine), public S3 ACLs, public access block disabled, IAM `Action: "*"`, public / unencrypted databases, hard-coded passwords |
| GitHub Actions | script injection from `github.event.*` in `run:` / `github-script` (the safe `env:` pattern isn't flagged), `pull_request_target` checking out PR code, `write-all` token, no `permissions` block, actions pinned to a moving branch |
| Any YAML | invalid YAML (reported, not silently skipped). Helm templates are skipped, since they aren't YAML until rendered |

## Evals

`evals/cases/` has 14 labelled cases: insecure files with the rules that must fire, and clean files that must produce nothing. `python -m evals.run` reports precision and recall, and CI fails below 95%.

```
14 cases, 27 rules exercised
precision 100.0%   recall 100.0%
```

Building the eval set caught two real bugs in the reviewer:
1. A workflow with `run: echo "status: ok"` is invalid YAML. The parser failed silently, so a "clean" case passed without being checked at all. The reviewer now reports invalid YAML.
2. The injection rule flagged the *safe* pattern (passing the value through `env:`). It now looks only inside scripts.

Running it on my own repositories also found real issues: workflows without a `permissions` block, and two containers running as root. They're fixed now.

## Design choices
- **Rules decide, the model explains.** The check's pass/fail comes only from deterministic rules, so the gate is reproducible. Claude adds context and extra findings that a human reviews.
- **Bounded input:** the diff sent to the model is capped (60k chars), and the cap is reported.
- **One comment per PR:** a hidden marker lets the action update its own comment instead of adding one on every push.
- **Least privilege:** the workflow needs only `contents: read` and `pull-requests: write`. On fork PRs there's no secret, so the review runs rules-only.

## Development
```bash
pip install -r requirements-dev.txt
pytest -q && python -m evals.run
```

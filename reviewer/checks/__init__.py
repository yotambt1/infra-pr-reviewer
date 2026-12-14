import re
from pathlib import PurePosixPath

from ..model import Finding
from . import dockerfile, github_actions, kubernetes, terraform


def kind_of(path: str, text: str) -> str | None:
    p = PurePosixPath(path)
    if p.name == "Dockerfile" or p.name.startswith("Dockerfile.") or p.suffix == ".dockerfile":
        return "dockerfile"
    if p.suffix == ".tf":
        return "terraform"
    if p.suffix in (".yml", ".yaml"):
        if ".github/workflows/" in path:
            return "github_actions"
        if "{{" in text and "/templates/" in f"/{path}":
            return None  # Helm template: not YAML until rendered (lint the rendered output instead)
        if re.search(r"^kind:\s*\w+", text, re.M) and re.search(r"^apiVersion:", text, re.M):
            return "kubernetes"
    return None


CHECKERS = {
    "dockerfile": dockerfile.check,
    "terraform": terraform.check,
    "github_actions": github_actions.check,
    "kubernetes": kubernetes.check,
}


def run(path: str, text: str) -> list[Finding]:
    k = kind_of(path, text)
    return CHECKERS[k](path, text) if k else []

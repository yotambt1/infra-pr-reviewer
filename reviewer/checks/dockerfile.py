import re

from ..model import Finding

SECRET_ENV = re.compile(r"^\s*(ENV|ARG)\s+\S*(PASSWORD|SECRET|TOKEN|API_KEY|ACCESS_KEY)\S*[ =]\S+", re.I)


def check(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    lines = text.splitlines()
    froms = [(i, line) for i, line in enumerate(lines, 1) if re.match(r"^\s*FROM\s", line, re.I)]
    users = [(i, line) for i, line in enumerate(lines, 1) if re.match(r"^\s*USER\s", line, re.I)]
    last_from = froms[-1][0] if froms else 0

    for i, line in froms:
        image = line.split()[1] if len(line.split()) > 1 else ""
        if image.lower() != "scratch" and "@sha256:" not in image and (":" not in image or image.endswith(":latest")):
            out.append(Finding("DOCKER_LATEST_BASE", "medium", path, i, f"base image '{image}' is not pinned",
                               "Use a specific tag (e.g. python:3.13-slim) or a digest."))
    final_users = [u for u in users if u[0] > last_from]
    if not final_users or re.match(r"^\s*USER\s+(root|0)\s*$", final_users[-1][1], re.I):
        out.append(Finding("DOCKER_ROOT_USER", "high", path, final_users[-1][0] if final_users else last_from or 1,
                           "the final image runs as root", "Create an unprivileged user and switch to it with USER before CMD."))
    for i, line in enumerate(lines, 1):
        if re.match(r"^\s*ADD\s+https?://", line, re.I):
            out.append(Finding("DOCKER_ADD_URL", "medium", path, i, "ADD downloads a remote file without verification",
                               "Use RUN curl with a checksum check (sha256sum -c), or COPY a vendored file."))
        if SECRET_ENV.match(line):
            out.append(Finding("DOCKER_SECRET", "critical", path, i, "a secret is baked into the image (ENV/ARG)",
                               "Never put secrets in the image. Pass them at runtime, or use BuildKit secrets (RUN --mount=type=secret)."))
        if re.search(r"curl[^|]*\|\s*(ba)?sh", line):
            out.append(Finding("DOCKER_CURL_PIPE_SH", "high", path, i, "pipes a remote script straight into a shell",
                               "Download, verify a checksum, then run it."))
    return out

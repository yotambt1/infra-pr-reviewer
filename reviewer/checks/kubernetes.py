"""Kubernetes manifest rules (Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, Pods)."""

import yaml

from ..model import Finding, line_of

WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet"}


def _pod_spec(doc: dict) -> dict | None:
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
    return (spec.get("template") or {}).get("spec")


def check(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        return [Finding("INVALID_YAML", "high", path, (mark.line + 1) if mark else 1,
                        f"the manifest is not valid YAML ({getattr(exc, 'problem', 'parse error')})",
                        "Fix the syntax. A common cause is an unquoted ': ' inside a value; quote it or use a block scalar (|).")]
    for doc in docs:
        if doc.get("kind") not in WORKLOADS:
            continue
        name = (doc.get("metadata") or {}).get("name", "?")
        pod = _pod_spec(doc) or {}
        base = text.find(f"name: {name}")

        def add(rule, sev, needle, msg, fix, base=base, prefix=f"{doc['kind']}/{name}"):
            out.append(Finding(rule, sev, path, line_of(text, needle, max(base, 0)), f"{prefix}: {msg}", fix))

        if pod.get("hostNetwork"):
            add("K8S_HOST_NETWORK", "high", "hostNetwork", "uses the node's network namespace",
                "Remove hostNetwork: true; expose the app through a Service instead.")
        if pod.get("hostPID") or pod.get("hostIPC"):
            add("K8S_HOST_NAMESPACES", "high", "host", "shares the node's PID/IPC namespace",
                "Remove hostPID / hostIPC.")
        for v in pod.get("volumes") or []:
            if "hostPath" in v:
                add("K8S_HOSTPATH", "high", "hostPath", f"mounts a hostPath volume ({v['hostPath'].get('path')})",
                    "Use a PersistentVolumeClaim, emptyDir or ConfigMap instead of hostPath.")
        pod_sc = pod.get("securityContext") or {}
        for c in (pod.get("containers") or []) + (pod.get("initContainers") or []):
            cname = c.get("name", "?")
            sc = c.get("securityContext") or {}
            image = str(c.get("image", ""))
            needle = f"- name: {cname}"
            if sc.get("privileged"):
                add("K8S_PRIVILEGED", "critical", "privileged", f"container '{cname}' runs privileged",
                    "Remove privileged: true. Grant only the specific capability you need (capabilities.add).")
            if sc.get("allowPrivilegeEscalation") is not False and not sc.get("privileged"):
                add("K8S_PRIV_ESCALATION", "medium", needle, f"container '{cname}' doesn't set allowPrivilegeEscalation: false",
                    "Add securityContext.allowPrivilegeEscalation: false.")
            run_as_root = sc.get("runAsUser", pod_sc.get("runAsUser")) == 0
            non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
            if run_as_root or not non_root:
                add("K8S_RUN_AS_ROOT", "high" if run_as_root else "medium", needle,
                    f"container '{cname}' may run as root" + (" (runAsUser: 0)" if run_as_root else ""),
                    "Set securityContext.runAsNonRoot: true and a non-zero runAsUser.")
            if image and (":" not in image.split("/")[-1] or image.endswith(":latest")) and "@sha256:" not in image:
                add("K8S_IMAGE_LATEST", "medium", image, f"container '{cname}' uses an unpinned image ({image})",
                    "Pin a specific version tag (or a digest), so deploys are reproducible and rollbacks work.")
            res = c.get("resources") or {}
            if not (res.get("requests") or {}).get("memory") or not (res.get("limits") or {}).get("memory"):
                add("K8S_NO_RESOURCES", "medium", needle, f"container '{cname}' has no memory request/limit",
                    "Set resources.requests (cpu, memory) and limits.memory so the scheduler and OOM behavior are predictable.")
            if doc["kind"] in {"Deployment", "StatefulSet", "DaemonSet"} and "readinessProbe" not in c and c in (pod.get("containers") or []):
                add("K8S_NO_READINESS", "low", needle, f"container '{cname}' has no readinessProbe",
                    "Add a readinessProbe so traffic only goes to pods that are ready (and rollouts wait for them).")
            for e in c.get("env") or []:
                if isinstance(e, dict) and "value" in e and any(k in e.get("name", "").upper() for k in ("PASSWORD", "SECRET", "TOKEN", "API_KEY")):
                    add("K8S_SECRET_IN_ENV", "high", e["name"], f"env var {e['name']} has a literal value in the manifest",
                        "Move it to a Secret and use valueFrom.secretKeyRef (or External Secrets).")
    return out

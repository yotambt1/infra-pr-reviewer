import re

from ..model import Finding

OPEN_CIDR = re.compile(r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"')


def _blocks(text: str):
    """Yield (resource_type, name, body, start_line) for each top-level resource block."""
    for m in re.finditer(r'^resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', text, re.M):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        yield m.group(1), m.group(2), text[m.end():i], text.count("\n", 0, m.start()) + 1


def check(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    for rtype, name, body, line in _blocks(text):
        ref = f"{rtype}.{name}"
        if rtype in ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
            ingress = body if rtype != "aws_security_group" else " ".join(re.findall(r"ingress\s*\{[^}]*\}", body, re.S))
            if (OPEN_CIDR.search(ingress) or 'cidr_ipv4 = "0.0.0.0/0"' in ingress.replace("  ", " ")) and re.search(r"(from_port|to_port)\s*=\s*(22|3389)\b", ingress):
                out.append(Finding("TF_OPEN_ADMIN_PORT", "critical", path, line, f"{ref}: SSH/RDP open to the whole internet (0.0.0.0/0)",
                                   "Restrict to a VPN/office CIDR, or drop SSH and use SSM Session Manager."))
            elif OPEN_CIDR.search(ingress) and re.search(r"from_port\s*=\s*0\b", ingress) and re.search(r"to_port\s*=\s*65535\b", ingress):
                out.append(Finding("TF_OPEN_ALL_PORTS", "critical", path, line, f"{ref}: all ports open to the internet",
                                   "Open only the ports the service needs, to the sources that need them."))
        if rtype == "aws_s3_bucket_acl" and re.search(r'acl\s*=\s*"public-read(-write)?"', body):
            out.append(Finding("TF_S3_PUBLIC_ACL", "critical", path, line, f"{ref}: bucket ACL makes objects public",
                               "Keep buckets private (block public access). Serve public files through CloudFront with OAC."))
        if rtype == "aws_s3_bucket_public_access_block" and re.search(r"(block_public_acls|block_public_policy|restrict_public_buckets)\s*=\s*false", body):
            out.append(Finding("TF_S3_PUBLIC_ACCESS_BLOCK_OFF", "high", path, line, f"{ref}: public access block is disabled",
                               "Set all four public access block settings to true."))
        if rtype in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy") and re.search(r'(?:"Action"|Action)\s*[:=]\s*"\*"', body):
            out.append(Finding("TF_IAM_WILDCARD_ACTION", "high", path, line, f'{ref}: IAM policy allows Action "*"',
                               "List only the actions the workload needs, scoped to specific resources."))
        if rtype in ("aws_db_instance", "aws_rds_cluster"):
            if re.search(r"publicly_accessible\s*=\s*true", body):
                out.append(Finding("TF_DB_PUBLIC", "critical", path, line, f"{ref}: database is publicly accessible",
                                   "Set publicly_accessible = false and reach it from inside the VPC."))
            if not re.search(r"storage_encrypted\s*=\s*true", body):
                out.append(Finding("TF_DB_UNENCRYPTED", "high", path, line, f"{ref}: storage encryption not enabled",
                                   "Set storage_encrypted = true (and optionally kms_key_id)."))
            if re.search(r'password\s*=\s*"[^"$]+"', body):
                out.append(Finding("TF_HARDCODED_SECRET", "critical", path, line, f"{ref}: hard-coded database password",
                                   "Use manage_master_user_password = true (Secrets Manager) or a variable marked sensitive."))
    return out

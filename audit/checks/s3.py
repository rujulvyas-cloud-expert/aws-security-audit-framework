from botocore.exceptions import ClientError

from audit.models import Finding

BLOCK_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def run(session, region):
    s3 = session.client("s3")
    findings = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        findings += _public_access(s3, name)
        findings += _encryption(s3, name)
        findings += _versioning(s3, name)
    return findings


def _public_access(s3, name):
    try:
        cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return [Finding("s3-public-access", name, "High",
                            "Bucket has no Block Public Access configuration.",
                            "Enable all four Block Public Access settings.",
                            "CIS 2.1.5")]
        raise
    missing = [k for k in BLOCK_KEYS if not cfg.get(k)]
    if missing:
        return [Finding("s3-public-access", name, "High",
                        "Block Public Access not fully enabled: " + ", ".join(missing),
                        "Enable all four Block Public Access settings.",
                        "CIS 2.1.5")]
    return []


def _encryption(s3, name):
    try:
        rules = s3.get_bucket_encryption(Bucket=name)[
            "ServerSideEncryptionConfiguration"]["Rules"]
    except ClientError as e:
        if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
            return [Finding("s3-encryption", name, "Medium",
                            "No default encryption configured.",
                            "Enable default encryption (SSE-KMS recommended).",
                            "CIS 2.1.1")]
        raise
    algos = {r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules}
    if "aws:kms" not in algos and "aws:kms:dsse" not in algos:
        return [Finding("s3-encryption", name, "Low",
                        "Bucket uses SSE-S3, not a customer-controlled KMS key.",
                        "Use SSE-KMS for sensitive data to get key policies and audit trails.",
                        "CIS 2.1.1")]
    return []


def _versioning(s3, name):
    status = s3.get_bucket_versioning(Bucket=name).get("Status")
    if status != "Enabled":
        return [Finding("s3-versioning", name, "Low",
                        "Versioning is not enabled.",
                        "Enable versioning to protect against deletion and overwrite.")]
    return []

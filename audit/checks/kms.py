from audit.models import Finding


def run(session, region):
    kms = session.client("kms", region_name=region)
    findings = []
    for page in kms.get_paginator("list_keys").paginate():
        for key in page["Keys"]:
            meta = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
            if (meta["KeyManager"] != "CUSTOMER" or meta["KeyState"] != "Enabled"
                    or meta.get("KeySpec") != "SYMMETRIC_DEFAULT"):
                continue
            if not kms.get_key_rotation_status(KeyId=key["KeyId"])["KeyRotationEnabled"]:
                findings.append(Finding(
                    "kms-rotation", key["KeyId"], "Medium",
                    "Customer managed key has rotation disabled.",
                    "Enable automatic key rotation.", "CIS 3.8"))
    return findings

from audit.models import Finding


def run(session, region):
    rds = session.client("rds", region_name=region)
    findings = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page["DBInstances"]:
            name = db["DBInstanceIdentifier"]
            if db.get("PubliclyAccessible"):
                findings.append(Finding("rds-public", name, "High",
                                        "Database instance is publicly accessible.",
                                        "Disable public access and use private subnets."))
            if not db.get("StorageEncrypted"):
                findings.append(Finding("rds-encryption", name, "Medium",
                                        "Database storage is not encrypted.",
                                        "Enable encryption at rest.", "CIS 2.3.1"))
    return findings

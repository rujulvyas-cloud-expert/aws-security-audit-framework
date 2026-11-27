from audit.models import Finding

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}


def run(session, region):
    ec2 = session.client("ec2", region_name=region)
    findings = _security_groups(ec2)
    findings += _volumes(ec2)
    findings += _snapshots(ec2)
    return findings


def _open_to_world(perm):
    v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
    v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
    return v4 or v6


def _security_groups(ec2):
    findings = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            for perm in sg.get("IpPermissions", []):
                if not _open_to_world(perm):
                    continue
                if perm.get("IpProtocol") == "-1":
                    findings.append(Finding(
                        "ec2-sg-open", sg["GroupId"], "High",
                        "Security group allows all traffic from the internet.",
                        "Restrict ingress to required ports and trusted CIDRs.", "CIS 5.2"))
                    continue
                low, high = perm.get("FromPort"), perm.get("ToPort")
                for port, label in ADMIN_PORTS.items():
                    if low is not None and low <= port <= high:
                        findings.append(Finding(
                            "ec2-sg-admin-port", sg["GroupId"], "High",
                            f"{label} (port {port}) is open to 0.0.0.0/0 or ::/0.",
                            "Restrict to a trusted IP range or use Session Manager.",
                            "CIS 5.2"))
    return findings


def _volumes(ec2):
    findings = []
    for page in ec2.get_paginator("describe_volumes").paginate():
        for vol in page["Volumes"]:
            if not vol.get("Encrypted"):
                findings.append(Finding(
                    "ec2-ebs-encryption", vol["VolumeId"], "Medium",
                    "EBS volume is not encrypted.",
                    "Enable EBS encryption by default and migrate volumes.", "CIS 2.2.1"))
    return findings


def _snapshots(ec2):
    findings = []
    paginator = ec2.get_paginator("describe_snapshots")
    for page in paginator.paginate(OwnerIds=["self"], RestorableByUserIds=["all"]):
        for snap in page["Snapshots"]:
            findings.append(Finding(
                "ec2-public-snapshot", snap["SnapshotId"], "High",
                "EBS snapshot is publicly restorable.",
                "Make the snapshot private."))
    return findings

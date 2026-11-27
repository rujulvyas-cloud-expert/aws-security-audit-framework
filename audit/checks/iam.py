from datetime import datetime, timezone

from botocore.exceptions import ClientError

from audit.models import Finding

MAX_KEY_AGE_DAYS = 90


def run(session, region):
    iam = session.client("iam")
    findings = _root(iam)
    findings += _users(iam)
    findings += _wildcard_policies(iam)
    return findings


def _root(iam):
    summary = iam.get_account_summary()["SummaryMap"]
    findings = []
    if not summary.get("AccountMFAEnabled"):
        findings.append(Finding("iam-root-mfa", "root", "High",
                                "Root account does not have MFA enabled.",
                                "Enable MFA on the root account.", "CIS 1.5"))
    if summary.get("AccountAccessKeysPresent"):
        findings.append(Finding("iam-root-keys", "root", "High",
                                "Root account has access keys.",
                                "Delete root access keys and use IAM roles.", "CIS 1.4"))
    return findings


def _users(iam):
    findings = []
    now = datetime.now(timezone.utc)
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            has_console = True
            try:
                iam.get_login_profile(UserName=name)
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchEntity":
                    has_console = False
                else:
                    raise
            if has_console and not iam.list_mfa_devices(UserName=name)["MFADevices"]:
                findings.append(Finding("iam-user-mfa", name, "High",
                                        "Console user has no MFA device.",
                                        "Require MFA for all console users.", "CIS 1.10"))
            for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                age = (now - key["CreateDate"]).days
                if key["Status"] == "Active" and age > MAX_KEY_AGE_DAYS:
                    findings.append(Finding(
                        "iam-key-age", f"{name}/{key['AccessKeyId']}", "Medium",
                        f"Active access key is {age} days old.",
                        f"Rotate access keys every {MAX_KEY_AGE_DAYS} days or less.",
                        "CIS 1.14"))
    return findings


def _as_list(value):
    return value if isinstance(value, list) else [value]


def _wildcard_policies(iam):
    findings = []
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope="Local", OnlyAttached=True):
        for policy in page["Policies"]:
            doc = iam.get_policy_version(
                PolicyArn=policy["Arn"], VersionId=policy["DefaultVersionId"]
            )["PolicyVersion"]["Document"]
            for stmt in _as_list(doc.get("Statement", [])):
                if (stmt.get("Effect") == "Allow"
                        and "*" in _as_list(stmt.get("Action", []))
                        and "*" in _as_list(stmt.get("Resource", []))):
                    findings.append(Finding(
                        "iam-admin-policy", policy["PolicyName"], "High",
                        "Policy allows all actions on all resources.",
                        "Replace with least-privilege permissions.", "CIS 1.16"))
                    break
    return findings

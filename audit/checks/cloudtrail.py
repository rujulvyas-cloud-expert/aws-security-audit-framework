from audit.models import Finding


def run(session, region):
    ct = session.client("cloudtrail", region_name=region)
    trails = ct.describe_trails(includeShadowTrails=False)["trailList"]
    if not trails:
        return [Finding("cloudtrail-enabled", "account", "High",
                        "No CloudTrail trail exists in this region.",
                        "Create a multi-region trail with log file validation.", "CIS 3.1")]
    findings = []
    for trail in trails:
        name = trail["Name"]
        if not trail.get("IsMultiRegionTrail"):
            findings.append(Finding("cloudtrail-multiregion", name, "Medium",
                                    "Trail is not multi-region.",
                                    "Enable multi-region logging.", "CIS 3.1"))
        if not trail.get("LogFileValidationEnabled"):
            findings.append(Finding("cloudtrail-validation", name, "Medium",
                                    "Log file validation is disabled.",
                                    "Enable log file validation.", "CIS 3.2"))
        status = ct.get_trail_status(Name=trail["TrailARN"])
        if not status.get("IsLogging"):
            findings.append(Finding("cloudtrail-logging", name, "High",
                                    "Trail is not currently logging.",
                                    "Start logging on this trail."))
    return findings

from dataclasses import dataclass, asdict

SEVERITIES = ("High", "Medium", "Low")


@dataclass
class Finding:
    check: str
    resource: str
    severity: str
    issue: str
    recommendation: str
    cis: str = ""

    def to_dict(self):
        return asdict(self)

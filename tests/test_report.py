import json

from audit.models import Finding
from audit.report import summarize, write_reports


def sample():
    return [
        Finding("a", "r1", "High", "issue", "fix"),
        Finding("b", "r2", "Low", "issue", "fix"),
        Finding("c", "r3", "High", "issue", "fix"),
    ]


def test_summarize_counts_by_severity():
    assert summarize(sample()) == {"High": 2, "Medium": 0, "Low": 1}


def test_write_reports_creates_files(tmp_path):
    meta = {"account": "123", "region": "us-east-1", "generated": "now"}
    write_reports(sample(), [], meta, tmp_path)
    data = json.loads((tmp_path / "report.json").read_text())
    assert data["summary"]["High"] == 2
    assert (tmp_path / "report.html").exists()

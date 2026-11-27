import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from audit.models import SEVERITIES


def summarize(findings):
    counts = Counter(f.severity for f in findings)
    return {s: counts.get(s, 0) for s in SEVERITIES}


def _sorted(findings):
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda f: (order.get(f.severity, 9), f.check))


def write_reports(findings, errors, meta, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    summary = summarize(findings)
    data = {
        "meta": meta,
        "summary": summary,
        "findings": [f.to_dict() for f in _sorted(findings)],
        "errors": errors,
    }
    (out / "report.json").write_text(json.dumps(data, indent=2, default=str))

    rows = "".join(
        "<tr class='{sev}'><td>{sev}</td><td>{check}</td><td>{res}</td>"
        "<td>{issue}</td><td>{fix}</td><td>{cis}</td></tr>".format(
            sev=html.escape(f.severity), check=html.escape(f.check),
            res=html.escape(f.resource), issue=html.escape(f.issue),
            fix=html.escape(f.recommendation), cis=html.escape(f.cis))
        for f in _sorted(findings)
    )
    err_html = "".join(f"<li>{html.escape(e)}</li>" for e in errors)
    page = f"""<!doctype html><html><head><meta charset="utf-8">
<title>AWS Security Audit Report</title>
<style>
body{{font-family:Arial,sans-serif;margin:2rem}}
table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:6px;text-align:left;font-size:14px}}
tr.High td:first-child{{color:#b00020;font-weight:bold}}
tr.Medium td:first-child{{color:#b26a00;font-weight:bold}}
</style></head><body>
<h1>AWS Security Audit Report</h1>
<p>Account: {html.escape(str(meta.get('account')))} |
Region: {html.escape(str(meta.get('region')))} |
Generated: {html.escape(str(meta.get('generated')))}</p>
<p>High: {summary['High']} | Medium: {summary['Medium']} | Low: {summary['Low']}</p>
<table><tr><th>Severity</th><th>Check</th><th>Resource</th><th>Issue</th>
<th>Recommendation</th><th>CIS</th></tr>{rows}</table>
<h2>Checks that could not run</h2><ul>{err_html or '<li>None</li>'}</ul>
</body></html>"""
    (out / "report.html").write_text(page)
    return out


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

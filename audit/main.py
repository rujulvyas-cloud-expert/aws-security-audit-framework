import argparse
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from audit.checks import CHECKS
from audit.report import now, summarize, write_reports


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="AWS security audit framework")
    p.add_argument("--profile", help="AWS CLI profile name")
    p.add_argument("--region", default="us-east-1", help="Region for regional checks")
    p.add_argument("--checks", nargs="+", choices=sorted(CHECKS),
                   default=sorted(CHECKS), help="Checks to run (default: all)")
    p.add_argument("--output-dir", default="reports", help="Where to write reports")
    p.add_argument("--fail-on-high", action="store_true",
                   help="Exit with code 1 if any High finding exists (for CI)")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    account = session.client("sts").get_caller_identity()["Account"]

    findings, errors = [], []
    for name in args.checks:
        try:
            results = CHECKS[name](session, args.region)
            findings.extend(results)
            print(f"[ok]   {name}: {len(results)} finding(s)")
        except (ClientError, BotoCoreError) as exc:
            errors.append(f"{name}: {exc}")
            print(f"[skip] {name}: {exc}", file=sys.stderr)

    meta = {"account": account, "region": args.region, "generated": now()}
    out = write_reports(findings, errors, meta, args.output_dir)
    summary = summarize(findings)
    print(f"\nHigh={summary['High']} Medium={summary['Medium']} Low={summary['Low']}")
    print(f"Reports written to {out}/")
    if args.fail_on_high and summary["High"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

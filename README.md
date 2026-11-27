# AWS Security Audit Framework

Automated AWS security audit framework for identifying common cloud security misconfigurations.
It runs read-only checks with Boto3, rates each finding by severity, maps it to a CIS AWS
Foundations control, and writes JSON and HTML reports.

## Checks

| Area | What it looks for |
|---|---|
| S3 | Missing Block Public Access, no/weak default encryption, versioning off |
| IAM | Root without MFA or with access keys, console users without MFA, old access keys, `*:*` policies |
| EC2 / VPC | SSH/RDP or all traffic open to the internet, unencrypted EBS volumes, public snapshots |
| CloudTrail | No trail, not multi-region, log validation off, not logging |
| KMS | Customer managed keys without rotation |
| RDS | Publicly accessible or unencrypted databases |

CIS control numbers are based on the CIS AWS Foundations Benchmark v1.4. Verify them against the
benchmark version you use, since numbering changes between versions.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Create an IAM user or role with the read-only policy in `policies/auditor-readonly.json`
and configure it with `aws configure --profile auditor`. Never commit AWS keys.

## Usage

```bash
python -m audit.main --profile auditor --region us-east-1
python -m audit.main --checks s3 iam --output-dir reports
python -m audit.main --fail-on-high      # exit code 1 if any High finding (for CI)
```

Reports are written to `reports/report.json` and `reports/report.html`.

## Test environment

`terraform/insecure_test.tf` creates deliberately insecure resources in a throwaway account.
Run the audit, fix the findings, run it again, then `terraform destroy`.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

## Limitations

- Audits one region at a time for regional services.
- Read-only: it reports findings but does not fix them.
- Covers a subset of CIS controls; it does not replace AWS Security Hub or a full assessment.

## Roadmap

- Multi-region and multi-account scanning with role assumption
- Safe auto-remediation (for example, enabling S3 Block Public Access)
- Security Hub and SNS integration

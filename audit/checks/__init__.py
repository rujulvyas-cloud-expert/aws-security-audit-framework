from . import cloudtrail, ec2, iam, kms, rds, s3

# name -> function(session, region) -> list[Finding]
CHECKS = {
    "s3": s3.run,
    "iam": iam.run,
    "ec2": ec2.run,
    "cloudtrail": cloudtrail.run,
    "kms": kms.run,
    "rds": rds.run,
}

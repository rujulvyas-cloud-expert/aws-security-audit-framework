# TEST ONLY: creates deliberately insecure resources so the audit has findings.
# Use a throwaway AWS account. Run `terraform destroy` when finished.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "test" {
  bucket_prefix = "audit-framework-test-"
  force_destroy = true
}

data "aws_vpc" "default" {
  default = true
}

resource "aws_security_group" "open_ssh" {
  name_prefix = "audit-test-open-ssh-"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

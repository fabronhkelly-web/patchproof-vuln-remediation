terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.75.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "= 2.8.1"
    }
  }

  # The bucket name holds the account ID, so it is passed at init time:
  #   terraform init -backend-config=bucket=patchproof-tfstate-<account>
  backend "s3" {
    key          = "fleet/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true # S3 native locking, no DynamoDB lock table
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "patchproof-vuln-remediation"
      ManagedBy = "terraform"
      Stack     = "fleet"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

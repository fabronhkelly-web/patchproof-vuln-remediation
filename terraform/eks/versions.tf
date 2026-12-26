terraform {
  required_version = ">= 1.10"

  required_providers {
    # terraform-aws-modules/eks 20.x (the OrbitWatch line, as Phase 5's plan asks) needs aws < 6.0,
    # so this stack pins the newest 5.x; the other PatchProof stacks stay on 6.75.0.
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.100.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "= 2.8.1"
    }
    time = {
      source  = "hashicorp/time"
      version = "= 0.13.1"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "= 4.1.0"
    }
    # used inside the EKS module (node user data, waits)
    cloudinit = {
      source  = "hashicorp/cloudinit"
      version = "= 2.4.1"
    }
    null = {
      source  = "hashicorp/null"
      version = "= 3.3.2"
    }
  }

  # The bucket name holds the account ID, so it is passed at init time:
  #   terraform init -backend-config=bucket=patchproof-tfstate-<account>
  backend "s3" {
    key          = "eks/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "patchproof-vuln-remediation"
      ManagedBy = "terraform"
      Stack     = "eks"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

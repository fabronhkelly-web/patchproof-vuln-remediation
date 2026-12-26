terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.75.0"
    }
  }

  # Same bootstrap state bucket as the fleet, its own key. The bucket name holds the account ID:
  #   terraform init -backend-config=bucket=patchproof-tfstate-<account>
  backend "s3" {
    key          = "reporting/terraform.tfstate"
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
      Stack     = "reporting"
    }
  }
}

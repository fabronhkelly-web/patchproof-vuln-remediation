# Works with both AWS provider lines in this repo: 6.x (fleet) and 5.x (eks: the EKS module 20.x needs < 6)
terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.100.0, < 7.0.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.8.1"
    }
  }
}

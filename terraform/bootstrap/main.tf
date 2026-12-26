###############################################################################
# PatchProof bootstrap (run once, local state, kept between phases)
#   1. KMS key + S3 bucket for the fleet stack's remote state (S3 native locking)
#   2. GitHub Actions role for this one repository (OIDC, no stored keys)
#   3. Phase 2: a second, READ-ONLY role for the tickets workflow (units file only)
#
# The GitHub OIDC provider already exists in the account and belongs to the
# OrbitWatch bootstrap stack: it is read here with a data source, never created.
###############################################################################

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.75.0"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "patchproof-vuln-remediation"
      ManagedBy = "terraform"
      Stack     = "bootstrap"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id   = data.aws_caller_identity.current.account_id
  github_owner = split("/", var.github_repository)[0]
  github_repo  = split("/", var.github_repository)[1]
  intel_bucket = "${var.intel_bucket_prefix}-${data.aws_caller_identity.current.account_id}"

  # GitHub sends the OIDC subject in one of two formats, depending on account settings:
  #   classic:       repo:<owner>/<repo>:ref:refs/heads/main
  #   immutable IDs: repo:<owner>@<owner-id>/<repo>@<repo-id>:ref:refs/heads/main
  # Both stay pinned to main of this one repo (no pull requests, no forks, no other repos).
  push_subjects = [
    "repo:${local.github_owner}/${local.github_repo}:ref:refs/heads/main",
    "repo:${local.github_owner}@*/${local.github_repo}@*:ref:refs/heads/main",
  ]
}

# --- KMS key for the state bucket ---------------------------------------------
resource "aws_kms_key" "state" {
  description             = "PatchProof Terraform state"
  enable_key_rotation     = true
  deletion_window_in_days = 7

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountAdministersKey"
      Effect    = "Allow"
      Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_kms_alias" "state" {
  name          = "alias/patchproof-tfstate"
  target_key_id = aws_kms_key.state.key_id
}

# --- Remote state bucket ------------------------------------------------------
resource "aws_s3_bucket" "state" {
  #checkov:skip=CKV_AWS_144:Cross-region replication of lab state is not worth the cost; the state can be rebuilt
  #checkov:skip=CKV_AWS_18:Access logging for a single-user lab state bucket; CloudTrail records the API calls
  #checkov:skip=CKV2_AWS_62:Event notifications are not needed for a state bucket
  bucket        = "patchproof-tfstate-${local.account_id}"
  force_destroy = true # lab: lets a final teardown delete old state versions
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration {
    status = "Enabled" # recover a corrupted or deleted state file
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.state.arn
    }
    bucket_key_enabled = true # fewer KMS calls, lower cost
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    id     = "expire-old-state-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.state]
}

# --- GitHub Actions role ------------------------------------------------------
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

resource "aws_iam_role" "github_ci" {
  name        = "patchproof-github-ci"
  description = "GitHub Actions for ${var.github_repository} (main branch only)"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = data.aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = local.push_subjects }
      }
    }]
  })
}

# Phase 1: CI may only push and read images in the PatchProof ECR repositories
# (Phase 3 adds the Jenkins image's repository, Phase 5 the k8s app's; the policy name is kept so it
# is updated in place). cosign signs keylessly (Sigstore, GitHub OIDC): no KMS key, no AWS permission.
resource "aws_iam_role_policy" "github_ci_ecr" {
  name = "ecr-push-patchproof-app"
  role = aws_iam_role.github_ci.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "EcrLogin"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      },
      {
        Sid    = "EcrPushPull"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:BatchGetImage",
          "ecr:CompleteLayerUpload",
          "ecr:DescribeImages",
          "ecr:DescribeRepositories",
          "ecr:GetDownloadUrlForLayer",
          "ecr:InitiateLayerUpload",
          "ecr:PutImage",
          "ecr:UploadLayerPart",
        ]
        Resource = [for r in [var.ecr_repository, var.jenkins_ecr_repository, var.k8s_ecr_repository] : "arn:${data.aws_partition.current.partition}:ecr:${var.region}:${local.account_id}:repository/${r}"]
      },
      {
        # Phase 5: cosign 3 stores the signature and the SBOM attestation as OCI referrers of the
        # image digest; `cosign verify` in CI lists them. The k8s app repository only.
        Sid      = "EcrSignatureReferrers"
        Effect   = "Allow"
        Action   = ["ecr:ListImageReferrers"]
        Resource = "arn:${data.aws_partition.current.partition}:ecr:${var.region}:${local.account_id}:repository/${var.k8s_ecr_repository}"
      },
    ]
  })
}

# --- Phase 2: tickets workflow role (read-only) -----------------------------------
# tickets.yml reads the remediation units file and nothing else. It opens and closes
# GitHub Issues with the workflow's own GITHUB_TOKEN, so there is no stored token.
# Same trust as the CI role: main branch of this repository only.
resource "aws_iam_role" "github_tickets" {
  name        = "patchproof-github-tickets"
  description = "GitHub Actions tickets workflow for ${var.github_repository} (main only): read units/ in the intel bucket"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = data.aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
        StringLike   = { "token.actions.githubusercontent.com:sub" = local.push_subjects }
      }
    }]
  })
}

# The intel bucket is made by the fleet stack and named by convention (like the ECR
# repository above), so this policy does not depend on the fleet being up.
resource "aws_iam_role_policy" "github_tickets_read" {
  name = "read-remediation-units"
  role = aws_iam_role.github_tickets.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadUnits"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "arn:${data.aws_partition.current.partition}:s3:::${local.intel_bucket}/units/*"
      },
      {
        # ListBucket on units/ only: a missing file then reads as 404, not AccessDenied
        Sid       = "ListUnits"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = "arn:${data.aws_partition.current.partition}:s3:::${local.intel_bucket}"
        Condition = { StringLike = { "s3:prefix" = ["units/*"] } }
      },
    ]
  })
}

###############################################################################
# Phase 3 artifacts bucket: the Ansible bundle and the remediation pipeline's evidence
# (change requests, approvals with the plan's SHA-256, step logs, Run Command output,
# before/after counts). Versioned, so an overwritten approval can still be shown.
# Destroyed with the fleet: scripts/p3.sh down copies it to ../.pp-logs first.
###############################################################################

resource "aws_s3_bucket" "artifacts" {
  #checkov:skip=CKV_AWS_145:SSE-S3 is enough for lab evidence and a public playbook bundle; a CMK adds a key policy for every instance role
  #checkov:skip=CKV_AWS_144:Cross-region replication is not worth it: the evidence is copied to the workstation before teardown
  #checkov:skip=CKV_AWS_18:Access logging for a lab bucket; CloudTrail records the API calls
  #checkov:skip=CKV2_AWS_62:No event notifications needed; the pipeline reads what it writes
  bucket        = "${var.name}-artifacts-${local.account_id}"
  force_destroy = true # teardown deletes every version (after p3.sh down has copied them)
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    id     = "expire-old-versions"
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

resource "aws_s3_bucket_policy" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.artifacts]
}

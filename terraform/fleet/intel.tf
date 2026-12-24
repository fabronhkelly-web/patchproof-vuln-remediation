###############################################################################
# Phase 2 threat data: CISA KEV + FIRST EPSS, refreshed daily
#   EventBridge schedule -> feeds Lambda -> intel bucket (versioned) + KEV table
#                         -> findings Lambda {"refresh": true}: enrich, score, units
###############################################################################

# --- Intel bucket: raw KEV catalog, EPSS cache, remediation units ------------------
# Versioned, so every past KEV catalog and units file can be shown later (Phase 4 evidence).
resource "aws_s3_bucket" "intel" {
  #checkov:skip=CKV_AWS_145:Public threat data and unit summaries; SSE-S3 avoids a KMS key and its key policy for the read-only tickets role
  #checkov:skip=CKV_AWS_144:Cross-region replication is not worth it: everything here is rebuilt by the feeds Lambda
  #checkov:skip=CKV_AWS_18:Access logging for a lab bucket; CloudTrail records the API calls
  #checkov:skip=CKV2_AWS_62:No event notifications needed; the schedule drives the pipeline
  bucket        = "${var.name}-intel-${local.account_id}"
  force_destroy = true # teardown deletes every version
}

resource "aws_s3_bucket_versioning" "intel" {
  bucket = aws_s3_bucket.intel.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "intel" {
  bucket = aws_s3_bucket.intel.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "intel" {
  bucket                  = aws_s3_bucket.intel.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "intel" {
  bucket = aws_s3_bucket.intel.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "intel" {
  bucket = aws_s3_bucket.intel.id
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

resource "aws_s3_bucket_policy" "intel" {
  bucket = aws_s3_bucket.intel.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.intel.arn, "${aws_s3_bucket.intel.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.intel]
}

# --- KEV table: one item per KEV CVE, read by the findings Lambda ------------------
resource "aws_dynamodb_table" "kev" {
  #checkov:skip=CKV_AWS_119:AWS-owned key encryption is on; the KEV catalog is public data
  name         = "${var.name}-kev"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "cve"

  attribute {
    name = "cve"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# --- Feeds Lambda ------------------------------------------------------------------
data "archive_file" "feeds" {
  type        = "zip"
  source_file = "${path.module}/../../lambda/feeds/feeds.py"
  output_path = "${path.module}/build/feeds.zip"
}

resource "aws_cloudwatch_log_group" "feeds" {
  #checkov:skip=CKV_AWS_338:30 days is enough for a lab; the feed copies themselves live in S3
  #checkov:skip=CKV_AWS_158:Log lines hold no secrets; CloudWatch's default encryption is used
  name              = "/aws/lambda/${var.name}-threat-feeds"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "feeds" {
  name = "${var.name}-threat-feeds"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "feeds" {
  name = "threat-feeds"
  role = aws_iam_role.feeds.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "FeedCopies"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = ["${aws_s3_bucket.intel.arn}/kev/*", "${aws_s3_bucket.intel.arn}/epss/*"]
      },
      {
        # Without ListBucket a missing object reads as AccessDenied instead of NoSuchKey
        Sid       = "ListFeedPrefixes"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = aws_s3_bucket.intel.arn
        Condition = { StringLike = { "s3:prefix" = ["kev/*", "epss/*"] } }
      },
      {
        Sid      = "KevTable"
        Effect   = "Allow"
        Action   = ["dynamodb:BatchWriteItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Scan"]
        Resource = aws_dynamodb_table.kev.arn
      },
      {
        Sid      = "FleetCves"
        Effect   = "Allow"
        Action   = ["dynamodb:Scan"]
        Resource = aws_dynamodb_table.findings.arn
      },
      {
        Sid      = "StartRefresh"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.ingest.arn
      },
      {
        Sid      = "OwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.feeds.arn}:*"
      },
    ]
  })
}

resource "aws_lambda_function" "feeds" {
  #checkov:skip=CKV_AWS_116:No DLQ needed: a failed run keeps the last good copy and the next day's run retries
  #checkov:skip=CKV_AWS_115:The account's Lambda concurrency limit is 10, so nothing can be reserved
  #checkov:skip=CKV_AWS_117:Reaches cisa.gov and api.first.org on the internet; a VPC would need a NAT gateway
  #checkov:skip=CKV_AWS_272:Code signing is out of scope for a one-file function deployed by Terraform
  #checkov:skip=CKV_AWS_173:Environment variables are resource names, not secrets
  #checkov:skip=CKV_AWS_50:X-Ray tracing is not needed for a two-request function
  function_name    = "${var.name}-threat-feeds"
  description      = "Daily CISA KEV + FIRST EPSS refresh into ${aws_s3_bucket.intel.bucket} and ${aws_dynamodb_table.kev.name}"
  role             = aws_iam_role.feeds.arn
  runtime          = "python3.13"
  handler          = "feeds.handler"
  filename         = data.archive_file.feeds.output_path
  source_code_hash = data.archive_file.feeds.output_base64sha256
  timeout          = 300 # about 85 EPSS requests at one every 0.5 s, plus retries
  memory_size      = 256

  environment {
    variables = {
      INTEL_BUCKET    = aws_s3_bucket.intel.bucket
      KEV_TABLE       = aws_dynamodb_table.kev.name
      FINDINGS_TABLE  = aws_dynamodb_table.findings.name
      INGEST_FUNCTION = aws_lambda_function.ingest.function_name
    }
  }

  depends_on = [aws_cloudwatch_log_group.feeds, aws_iam_role_policy.feeds]
}

# --- Daily schedule: 06:00 UTC (CISA usually publishes during US working hours) ----
resource "aws_cloudwatch_event_rule" "feeds_daily" {
  name                = "${var.name}-threat-feeds-daily"
  description         = "Refresh KEV and EPSS, then re-enrich and re-score every finding"
  schedule_expression = "cron(0 6 * * ? *)"
}

resource "aws_cloudwatch_event_target" "feeds_daily" {
  rule  = aws_cloudwatch_event_rule.feeds_daily.name
  arn   = aws_lambda_function.feeds.arn
  input = jsonencode({ kev = true, epss = true, then_refresh = true })
}

resource "aws_lambda_permission" "feeds_daily" {
  statement_id  = "AllowDailySchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.feeds.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.feeds_daily.arn
}

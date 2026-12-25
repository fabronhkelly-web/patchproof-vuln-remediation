###############################################################################
# Findings store: Inspector -> EventBridge -> Lambda (normalize) -> DynamoDB
###############################################################################

# --- Table ----------------------------------------------------------------------
# One item per (finding, vulnerable package). Schema: see README "Findings schema".
resource "aws_dynamodb_table" "findings" {
  #checkov:skip=CKV_AWS_119:AWS-owned key encryption is on; a CMK would add $1/month and key-policy work for public CVE data
  name         = "${var.name}-findings"
  billing_mode = "PAY_PER_REQUEST" # pennies for a few thousand items, nothing when idle
  hash_key     = "finding_id"

  attribute {
    name = "finding_id"
    type = "S"
  }
  attribute {
    name = "cve"
    type = "S"
  }
  attribute {
    name = "finding_arn"
    type = "S"
  }

  # Phase 2 groups findings by CVE (one GitHub Issue per group)
  global_secondary_index {
    name            = "cve-index"
    projection_type = "ALL"
    key_schema {
      attribute_name = "cve"
      key_type       = "HASH"
    }
  }

  # Phase 3: every item of one finding, so the ingest can close the items for packages a
  # finding no longer lists (README issue 42). Keys plus status are all it needs.
  global_secondary_index {
    name               = "finding-arn-index"
    projection_type    = "INCLUDE"
    non_key_attributes = ["status"]
    key_schema {
      attribute_name = "finding_arn"
      key_type       = "HASH"
    }
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# --- Lambda -----------------------------------------------------------------------
# ingest.py plus the Phase 2 modules it imports (intel.py, scoring.py, units.py)
data "archive_file" "ingest" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambda/findings"
  excludes    = ["__pycache__", "__pycache__/*", "**/*.pyc"]
  output_path = "${path.module}/build/findings-ingest.zip"
}

resource "aws_cloudwatch_log_group" "ingest" {
  #checkov:skip=CKV_AWS_338:30 days is enough for a lab; the findings themselves live in DynamoDB
  #checkov:skip=CKV_AWS_158:Log lines hold no secrets; CloudWatch's default encryption is used
  name              = "/aws/lambda/${var.name}-findings-ingest"
  retention_in_days = var.log_retention_days
}

resource "aws_iam_role" "ingest" {
  name = "${var.name}-findings-ingest"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "ingest" {
  name = "findings-ingest"
  role = aws_iam_role.ingest.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Scan: the Phase 2 enrich/score passes read every item
        Sid      = "WriteFindings"
        Effect   = "Allow"
        Action   = ["dynamodb:UpdateItem", "dynamodb:DescribeTable", "dynamodb:Scan"]
        Resource = aws_dynamodb_table.findings.arn
      },
      {
        # Query: a finding's other items (closing those for packages the finding dropped)
        Sid      = "QueryFindingItems"
        Effect   = "Allow"
        Action   = ["dynamodb:Query"]
        Resource = "${aws_dynamodb_table.findings.arn}/index/finding-arn-index"
      },
      {
        Sid      = "ReadKev"
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:GetItem"]
        Resource = aws_dynamodb_table.kev.arn
      },
      {
        Sid      = "ReadThreatData"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.intel.arn}/kev/*", "${aws_s3_bucket.intel.arn}/epss/*"]
      },
      {
        Sid       = "ListThreatData"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = aws_s3_bucket.intel.arn
        Condition = { StringLike = { "s3:prefix" = ["kev/*", "epss/*"] } }
      },
      {
        Sid      = "WriteUnits"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = "${aws_s3_bucket.intel.arn}/units/*"
      },
      {
        Sid      = "OwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.ingest.arn}:*"
      },
      {
        # Neither action supports resource-level permissions
        Sid      = "ReadFindingsAndInstanceTags"
        Effect   = "Allow"
        Action   = ["inspector2:ListFindings", "ec2:DescribeTags"]
        Resource = "*"
      },
      {
        Sid      = "ReadImageRepoTags"
        Effect   = "Allow"
        Action   = ["ecr:ListTagsForResource"]
        Resource = [aws_ecr_repository.app.arn, aws_ecr_repository.jenkins.arn]
      },
    ]
  })
}

resource "aws_lambda_function" "ingest" {
  #checkov:skip=CKV_AWS_116:No DLQ needed: a lost event is recovered by re-running the backfill (scripts/p1.sh scan-wait)
  #checkov:skip=CKV_AWS_115:The account's Lambda concurrency limit is 10, so nothing can be reserved
  #checkov:skip=CKV_AWS_117:Calls only public AWS APIs; a VPC would need endpoints or a NAT gateway for no gain
  #checkov:skip=CKV_AWS_272:Code signing is out of scope for a one-file function deployed by Terraform
  #checkov:skip=CKV_AWS_173:Environment variables are resource names, not secrets
  #checkov:skip=CKV_AWS_50:X-Ray tracing is not needed for a single-step function
  function_name    = "${var.name}-findings-ingest"
  description      = "Normalize, enrich and score Amazon Inspector findings in ${aws_dynamodb_table.findings.name}"
  role             = aws_iam_role.ingest.arn
  runtime          = "python3.13"
  handler          = "ingest.handler"
  filename         = data.archive_file.ingest.output_path
  source_code_hash = data.archive_file.ingest.output_base64sha256
  timeout          = 900 # Lambda's maximum: the backfill writes ~15,000 findings one by one
  memory_size      = 512 # the score pass holds the units of ~28,000 items; more memory also means more CPU

  environment {
    variables = {
      TABLE_NAME    = aws_dynamodb_table.findings.name
      KEV_TABLE     = aws_dynamodb_table.kev.name
      INTEL_BUCKET  = aws_s3_bucket.intel.bucket
      WRITE_WORKERS = "16"
    }
  }

  depends_on = [aws_cloudwatch_log_group.ingest, aws_iam_role_policy.ingest]
}

# --- EventBridge ------------------------------------------------------------------
# Inspector publishes every created or updated finding to the default event bus.
resource "aws_cloudwatch_event_rule" "inspector_findings" {
  name        = "${var.name}-inspector-findings"
  description = "Every Amazon Inspector finding (created or updated) to the findings Lambda"
  event_pattern = jsonencode({
    source        = ["aws.inspector2"]
    "detail-type" = ["Inspector2 Finding"]
  })
}

resource "aws_cloudwatch_event_target" "ingest" {
  rule = aws_cloudwatch_event_rule.inspector_findings.name
  arn  = aws_lambda_function.ingest.arn

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 10
  }
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.ingest.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.inspector_findings.arn
}

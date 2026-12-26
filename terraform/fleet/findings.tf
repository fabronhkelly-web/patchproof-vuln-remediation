###############################################################################
# Findings store and Phase 2 threat data, from the shared module (terraform/modules/findings).
# Phase 5 moved findings.tf and intel.tf there unchanged, so the EKS stack can use the same
# table, threat feeds and scoring Lambda. The moved blocks keep every address, so a fleet
# plan shows no change from the move itself.
###############################################################################

module "findings" {
  source = "../modules/findings"

  name                  = var.name
  log_retention_days    = var.log_retention_days
  image_repository_arns = [aws_ecr_repository.app.arn, aws_ecr_repository.jenkins.arn]
}

moved {
  from = aws_dynamodb_table.findings
  to   = module.findings.aws_dynamodb_table.findings
}
moved {
  from = aws_cloudwatch_log_group.ingest
  to   = module.findings.aws_cloudwatch_log_group.ingest
}
moved {
  from = aws_iam_role.ingest
  to   = module.findings.aws_iam_role.ingest
}
moved {
  from = aws_iam_role_policy.ingest
  to   = module.findings.aws_iam_role_policy.ingest
}
moved {
  from = aws_lambda_function.ingest
  to   = module.findings.aws_lambda_function.ingest
}
moved {
  from = aws_cloudwatch_event_rule.inspector_findings
  to   = module.findings.aws_cloudwatch_event_rule.inspector_findings
}
moved {
  from = aws_cloudwatch_event_target.ingest
  to   = module.findings.aws_cloudwatch_event_target.ingest
}
moved {
  from = aws_lambda_permission.events
  to   = module.findings.aws_lambda_permission.events
}
moved {
  from = aws_s3_bucket.intel
  to   = module.findings.aws_s3_bucket.intel
}
moved {
  from = aws_s3_bucket_versioning.intel
  to   = module.findings.aws_s3_bucket_versioning.intel
}
moved {
  from = aws_s3_bucket_server_side_encryption_configuration.intel
  to   = module.findings.aws_s3_bucket_server_side_encryption_configuration.intel
}
moved {
  from = aws_s3_bucket_public_access_block.intel
  to   = module.findings.aws_s3_bucket_public_access_block.intel
}
moved {
  from = aws_s3_bucket_ownership_controls.intel
  to   = module.findings.aws_s3_bucket_ownership_controls.intel
}
moved {
  from = aws_s3_bucket_lifecycle_configuration.intel
  to   = module.findings.aws_s3_bucket_lifecycle_configuration.intel
}
moved {
  from = aws_s3_bucket_policy.intel
  to   = module.findings.aws_s3_bucket_policy.intel
}
moved {
  from = aws_dynamodb_table.kev
  to   = module.findings.aws_dynamodb_table.kev
}
moved {
  from = aws_cloudwatch_log_group.feeds
  to   = module.findings.aws_cloudwatch_log_group.feeds
}
moved {
  from = aws_iam_role.feeds
  to   = module.findings.aws_iam_role.feeds
}
moved {
  from = aws_iam_role_policy.feeds
  to   = module.findings.aws_iam_role_policy.feeds
}
moved {
  from = aws_lambda_function.feeds
  to   = module.findings.aws_lambda_function.feeds
}
moved {
  from = aws_cloudwatch_event_rule.feeds_daily
  to   = module.findings.aws_cloudwatch_event_rule.feeds_daily
}
moved {
  from = aws_cloudwatch_event_target.feeds_daily
  to   = module.findings.aws_cloudwatch_event_target.feeds_daily
}
moved {
  from = aws_lambda_permission.feeds_daily
  to   = module.findings.aws_lambda_permission.feeds_daily
}

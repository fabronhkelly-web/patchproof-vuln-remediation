output "findings_table" {
  value = aws_dynamodb_table.findings.name
}

output "findings_table_arn" {
  value = aws_dynamodb_table.findings.arn
}

output "ingest_function" {
  value = aws_lambda_function.ingest.function_name
}

output "intel_bucket" {
  value = aws_s3_bucket.intel.bucket
}

output "intel_bucket_arn" {
  value = aws_s3_bucket.intel.arn
}

output "kev_table" {
  value = aws_dynamodb_table.kev.name
}

output "feeds_function" {
  value = aws_lambda_function.feeds.function_name
}

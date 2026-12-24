output "state_bucket" {
  description = "Pass to the fleet stack: terraform init -backend-config=bucket=<this>"
  value       = aws_s3_bucket.state.id
}

output "state_kms_key_arn" {
  description = "KMS key that encrypts the state bucket."
  value       = aws_kms_key.state.arn
}

output "github_ci_role_arn" {
  description = "Stored as the GitHub Actions secret AWS_ROLE_ARN."
  value       = aws_iam_role.github_ci.arn
}

output "github_tickets_role_arn" {
  description = "Stored as the GitHub Actions secret AWS_TICKETS_ROLE_ARN."
  value       = aws_iam_role.github_tickets.arn
}

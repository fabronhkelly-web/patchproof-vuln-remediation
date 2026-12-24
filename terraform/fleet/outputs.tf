output "fleet" {
  description = "Each instance with its OS, patch group, risk tags and the AMI it was launched from."
  value = {
    for k, i in aws_instance.fleet : k => {
      instance_id = i.id
      os          = local.instances[k].os
      patch_group = local.instances[k].patch_group
      criticality = local.instances[k].criticality
      exposure    = local.instances[k].exposure
      ami         = i.ami
      ami_name    = data.aws_ami.pinned[i.ami].name
      ami_created = data.aws_ami.pinned[i.ami].creation_date
    }
  }
}

output "vpc_id" {
  value = aws_vpc.fleet.id
}

output "security_group_id" {
  value = aws_security_group.fleet.id
}

output "ecr_repository" {
  value = aws_ecr_repository.app.name
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "findings_table" {
  value = aws_dynamodb_table.findings.name
}

output "ingest_function" {
  value = aws_lambda_function.ingest.function_name
}

output "intel_bucket" {
  value = aws_s3_bucket.intel.bucket
}

output "kev_table" {
  value = aws_dynamodb_table.kev.name
}

output "feeds_function" {
  value = aws_lambda_function.feeds.function_name
}

output "fleet" {
  description = "Each instance with its OS, patch group, risk tags, the AMI it was launched from and its current root image."
  value = {
    for k, i in aws_instance.fleet : k => {
      instance_id = i.id
      os          = local.instances[k].os
      patch_group = local.instances[k].patch_group
      criticality = local.instances[k].criticality
      exposure    = local.instances[k].exposure
      ami         = local.instances[k].ami
      ami_name    = data.aws_ami.pinned[local.instances[k].ami].name
      ami_created = data.aws_ami.pinned[local.instances[k].ami].creation_date
      # The image the root volume now comes from: a pre-patch AMI after a rollback
      root_image = i.ami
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

# --- Phase 3 -------------------------------------------------------------------------
output "artifacts_bucket" {
  value = aws_s3_bucket.artifacts.bucket
}

output "jenkins_instance_id" {
  value = aws_instance.fleet["pp-tools-jenkins"].id
}

output "jenkins_ecr_repository" {
  value = aws_ecr_repository.jenkins.name
}

output "jenkins_password_parameter" {
  description = "SecureString made by the Jenkins host on first boot (not managed by Terraform)."
  value       = local.jenkins_password_ssm
}

output "patch_baselines" {
  value = { for k, b in aws_ssm_patch_baseline.security : k => { id = b.id, os = b.operating_system } }
}

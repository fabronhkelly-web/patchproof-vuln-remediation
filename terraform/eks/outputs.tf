output "cluster_name" {
  value = module.eks.cluster_name
}

output "cluster_version" {
  value = module.eks.cluster_version
}

output "node_group" {
  value = module.eks.eks_managed_node_groups["system"].node_group_id
}

output "ecr_repository" {
  value = aws_ecr_repository.app.name
}

output "ecr_repository_url" {
  description = "Holds the account ID: scripts/p5.sh masks it on screen and passes it to Argo CD at run time, never to Git."
  value       = aws_ecr_repository.app.repository_url
}

output "cosign_key_alias" {
  value = aws_kms_alias.cosign.name
}

output "kms_key_arn" {
  value = module.eks.kms_key_arn
}

output "audit_log_group" {
  value = module.eks.cloudwatch_log_group_name
}

output "findings_table" {
  value = module.findings.findings_table
}

output "ingest_function" {
  value = module.findings.ingest_function
}

output "intel_bucket" {
  value = module.findings.intel_bucket
}

output "kev_table" {
  value = module.findings.kev_table
}

output "feeds_function" {
  value = module.findings.feeds_function
}

output "app_namespace" {
  value = var.app_namespace
}

output "collector_namespace" {
  value = var.collector_namespace
}

output "vpc_id" {
  description = "scripts/p5.sh down uses it to find ENIs the VPC CNI may leave behind."
  value       = aws_vpc.eks.id
}

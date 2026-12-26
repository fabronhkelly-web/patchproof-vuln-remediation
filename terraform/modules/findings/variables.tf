variable "name" {
  description = "Prefix for resource names (patchproof: the table is patchproof-findings in every stack)."
  type        = string
}

variable "log_retention_days" {
  description = "Retention for the two Lambdas' log groups."
  type        = number
  default     = 30
}

variable "image_repository_arns" {
  description = "ECR repositories whose tags (PatchGroup, Criticality, Exposure) give an image finding its risk context."
  type        = list(string)
}

variable "trivy_reports" {
  description = "Phase 5: accept Trivy Operator snapshots under s3://<intel>/trivy/ (bucket notification to the ingest Lambda)."
  type        = bool
  default     = false
}

variable "units_scope" {
  description = "Phase 5: patch-group prefix this table covers (k8s-), written into units/latest.json so the tickets workflow only opens and closes those issues. Empty: every patch group (Phases 1-3)."
  type        = string
  default     = ""
}

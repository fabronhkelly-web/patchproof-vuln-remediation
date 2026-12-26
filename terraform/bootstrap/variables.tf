variable "region" {
  description = "AWS region for the state bucket and everything else."
  type        = string
  default     = "us-east-1"
}

variable "github_repository" {
  description = "GitHub repository (owner/name) whose main branch may assume the CI role."
  type        = string
  default     = "fabronhkelly-web/patchproof-vuln-remediation"

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repository))
    error_message = "Use the owner/name form, e.g. octocat/patchproof-vuln-remediation."
  }
}

variable "ecr_repository" {
  description = "Name of the ECR repository CI pushes the sample image to (created by the fleet stack)."
  type        = string
  default     = "patchproof-app"
}

variable "jenkins_ecr_repository" {
  description = "Phase 3: ECR repository CI pushes the Jenkins image to (created by the fleet stack)."
  type        = string
  default     = "patchproof-jenkins"
}

variable "k8s_ecr_repository" {
  description = "Phase 5: ECR repository CI pushes the k8s app image to and signs in (created by the eks stack)."
  type        = string
  default     = "patchproof-k8s-app"
}

variable "intel_bucket_prefix" {
  description = "Prefix of the fleet stack's intel bucket (<prefix>-<account>); the tickets role may read its units/ files."
  type        = string
  default     = "patchproof-intel"
}

variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "dashboard_name" {
  description = "CloudWatch dashboard name."
  type        = string
  default     = "patchproof-sla"
}

variable "repo_url" {
  description = "The public GitHub repository (links in the text widgets)."
  type        = string
  default     = "https://github.com/fabronhkelly-web/patchproof-vuln-remediation"
}

variable "start" {
  description = "Dashboard time range start (UTC): before the Phase 1 baseline (2026-12-24T08:40:56Z)."
  type        = string
  default     = "2026-12-24T00:00:00.000Z"
}

variable "end" {
  description = "Dashboard time range end (UTC): after the after-build-#6 scan (2026-12-25T20:35:49Z)."
  type        = string
  default     = "2026-12-26T00:00:00.000Z"
}

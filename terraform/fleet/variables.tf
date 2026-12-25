variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "availability_zone_id" {
  description = "One AZ for the whole fleet, by zone ID (stable across accounts). t3.micro is offered in use1-az1, az2, az4, az5, az6."
  type        = string
  default     = "use1-az1"
}

variable "name" {
  description = "Prefix for resource names."
  type        = string
  default     = "patchproof"
}

variable "instance_type" {
  description = "Default size for the fleet. t3.small (2 GiB), not t3.micro: in Phase 3 a full AL2023 dnf upgrade through AWS-RunPatchBaseline swapped a 916 MB t3.micro into the ground (SSM ConnectionLost, CPU credits 0). +$0.0104/h per instance; the RHEL fee is per vCPU, the same on both. An instance can override it."
  type        = string
  default     = "t3.small"
}

variable "include_rhel" {
  description = "Add the RHEL 9 instance. It costs about $0.029/h more than an Amazon Linux or Ubuntu t3.micro (license fee)."
  type        = bool
  default     = true
}

# The fleet. AMIs are pinned on purpose to images a few months old, so Inspector has real
# findings to report. Each one was looked up with `aws ec2 describe-images --include-deprecated`
# on 2026-12-23; ami_date is its CreationDate. Amazon deprecates AL2023 AMIs after 90 days,
# which hides them from searches but still allows launching them by ID.
#
# Phase 3 adds one entry, the Jenkins server (patch group "tools"). It is a tool, not a
# planted target, so it runs the CURRENT AL2023 AMI (looked up 2026-12-24 from
# /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-x86_64) on a t3.small:
# Jenkins in Docker needs about 2 GiB. Nothing else in the fleet changes.
variable "instances" {
  description = "Fleet members: OS, pinned AMI, patch group and risk tags."
  type = map(object({
    os            = string # al2023 | ubuntu2404 | ubuntu2204 | rhel9
    ami           = string
    ami_name      = string
    ami_date      = string
    patch_group   = string           # canary | prod | tools
    criticality   = string           # high | medium | low
    exposure      = string           # internet | internal
    instance_type = optional(string) # default: var.instance_type
    root_gib      = optional(number, 10)
  }))

  default = {
    "pp-canary-al2023" = {
      os          = "al2023"
      ami         = "ami-0d3ea3be63e250129"
      ami_name    = "al2023-ami-2023.12.20260917.1-kernel-6.1-x86_64"
      ami_date    = "2026-09-17"
      patch_group = "canary"
      criticality = "low"
      exposure    = "internal"
    }
    "pp-canary-ubuntu24" = {
      os          = "ubuntu2404"
      ami         = "ami-025d99823a4caad37"
      ami_name    = "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-20260904"
      ami_date    = "2026-09-04"
      patch_group = "canary"
      criticality = "medium"
      exposure    = "internet"
    }
    "pp-prod-al2023" = {
      os          = "al2023"
      ami         = "ami-0d3ea3be63e250129"
      ami_name    = "al2023-ami-2023.12.20260917.1-kernel-6.1-x86_64"
      ami_date    = "2026-09-17"
      patch_group = "prod"
      criticality = "high"
      exposure    = "internet"
    }
    "pp-prod-ubuntu22" = {
      os          = "ubuntu2204"
      ami         = "ami-05a3e9423ae4d7a19"
      ami_name    = "ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-20260904"
      ami_date    = "2026-09-04"
      patch_group = "prod"
      criticality = "medium"
      exposure    = "internal"
    }
    "pp-prod-rhel9" = {
      os          = "rhel9"
      ami         = "ami-07006ea0a33e11e4e"
      ami_name    = "RHEL-9.6.0_HVM-20260811-x86_64-0-Hourly2-GP3"
      ami_date    = "2026-08-11"
      patch_group = "prod"
      criticality = "high"
      exposure    = "internal"
    }
    "pp-tools-jenkins" = {
      os            = "al2023"
      ami           = "ami-0ef46b6cf044a28ae"
      ami_name      = "al2023-ami-2023.12.20261219.0-kernel-6.1-x86_64"
      ami_date      = "2026-12-19"
      patch_group   = "tools"
      criticality   = "high"
      exposure      = "internal"
      instance_type = "t3.small" # +$0.0104/h over a t3.micro; Jenkins (JVM) + Docker need ~2 GiB
      root_gib      = 20         # the Jenkins image (~1.5 GB unpacked) and its build history
    }
  }

  validation {
    condition = alltrue([for k, v in var.instances :
      contains(["al2023", "ubuntu2404", "ubuntu2204", "rhel9"], v.os) &&
      contains(["canary", "prod", "tools"], v.patch_group) &&
      contains(["high", "medium", "low"], v.criticality) &&
      contains(["internet", "internal"], v.exposure)
    ])
    error_message = "os, patch_group, criticality or exposure has a value outside the allowed list."
  }
}

variable "ecr_repository" {
  description = "ECR repository for the sample container image (the CI role in bootstrap is limited to this name)."
  type        = string
  default     = "patchproof-app"
}

variable "jenkins_ecr_repository" {
  description = "ECR repository for the Jenkins image (the official LTS image, pinned by digest, plus pinned plugins); CI pushes it, Inspector scans it."
  type        = string
  default     = "patchproof-jenkins"
}

variable "log_retention_days" {
  description = "Retention for the findings Lambda's log group."
  type        = number
  default     = 30
}

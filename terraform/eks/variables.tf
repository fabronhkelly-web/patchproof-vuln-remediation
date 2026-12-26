variable "region" {
  description = "AWS region. Must match the backend block in versions.tf."
  type        = string
  default     = "us-east-1"
}

variable "name" {
  description = "Prefix shared with the fleet stack: the findings table is patchproof-findings in both."
  type        = string
  default     = "patchproof"
}

variable "cluster_name" {
  type    = string
  default = "patchproof-k8s"
}

# The newest EKS version in STANDARD support on 2026-12-25 (aws eks describe-cluster-versions,
# saved by scripts/p5.sh cost): 1.37, released 2026-09-30, end of standard support 2027-11-30.
# Extended support would bill $0.60/h instead of $0.10/h.
variable "kubernetes_version" {
  type    = string
  default = "1.37"
}

variable "api_allowed_cidrs" {
  description = "Who may reach the public EKS API endpoint: the owner's current IP as x.x.x.x/32 (scripts/p5.sh plan fills it in)."
  type        = list(string)

  validation {
    condition     = length(var.api_allowed_cidrs) > 0 && alltrue([for c in var.api_allowed_cidrs : can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/32$", c))])
    error_message = "Give single addresses as /32 only; never 0.0.0.0/0."
  }
}

variable "availability_zone_ids" {
  description = "EKS needs subnets in two AZs. By zone ID, as the fleet stack does."
  type        = list(string)
  default     = ["use1-az1", "use1-az2"]
}

variable "vpc_cidr" {
  type    = string
  default = "10.40.0.0/16"
}

variable "node_instance_type" {
  description = "t3.medium (4 GiB, 17 pods with the VPC CNI): Argo CD, Kyverno, Trivy Operator and its scan jobs need about 2.3 GiB of requests and 21 pods; 2 x t3.small (2 GiB, 11 pods each) is too tight."
  type        = string
  default     = "t3.medium"
}

variable "node_count" {
  type    = number
  default = 2
}

variable "node_disk_gib" {
  description = "Root volume per node (gp3): images, the Trivy DB of each scan job and the container logs."
  type        = number
  default     = 20
}

# The EKS-optimized AL2023 AMI for 1.37, pinned by release
# (/aws/service/eks/optimized-ami/1.37/amazon-linux-2023/x86_64/standard/recommended/release_version on 2026-12-25).
variable "node_ami_release_version" {
  type    = string
  default = "1.37.4-20261220"
}

# The newest add-on build for 1.37 on 2026-12-25 (aws eks describe-addon-versions --kubernetes-version 1.37)
variable "addon_versions" {
  type = map(string)
  default = {
    vpc-cni                = "v1.23.4-eksbuild.3"
    coredns                = "v1.14.7-eksbuild.48"
    kube-proxy             = "v1.37.0-eksbuild.51"
    eks-pod-identity-agent = "v1.5.0-eksbuild.3"
  }
}

variable "ecr_repository" {
  description = "The k8s app image (CI pushes it, cosign signs it, Kyverno verifies it)."
  type        = string
  default     = "patchproof-k8s-app"
}

variable "app_namespace" {
  type    = string
  default = "pp-app"
}

variable "collector_namespace" {
  type    = string
  default = "pp-collector"
}

variable "log_retention_days" {
  description = "Control-plane audit logs and the two Lambdas' logs: 1 day (lab)."
  type        = number
  default     = 1
}

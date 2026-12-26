###############################################################################
# EKS: the OrbitWatch pattern (../orbitwatch-eks-platform/terraform/platform/eks.tf), smaller.
# Copied: the module and its line (20.x), API-only access entries, audit logs, KMS secrets
# encryption, the vpc-cni NetworkPolicy switch, IMDSv2 with hop limit 1, SSM on the node role.
# Changed: no Karpenter, one node group of 2 x t3.medium, public subnets, every add-on and
# the node AMI pinned, 1-day log retention, nodes tagged with their PatchProof risk context.
###############################################################################

module "eks" {
  #checkov:skip=CKV_TF_1:Terraform Registry module pinned to one exact, immutable version (20.37.2); providers are pinned by the lock file
  source  = "terraform-aws-modules/eks/aws"
  version = "20.37.2" # the newest 20.x (2025-07-17)

  cluster_name    = var.cluster_name
  cluster_version = var.kubernetes_version

  # Public endpoint for kubectl from the owner's machine, limited to its /32 (never 0.0.0.0/0).
  # Nodes reach the API over the private endpoint.
  cluster_endpoint_public_access       = true
  cluster_endpoint_public_access_cidrs = var.api_allowed_cidrs
  cluster_endpoint_private_access      = true

  # Access entries only (no aws-auth ConfigMap). The one entry is the SSO role running
  # terraform apply: the owner, as cluster admin. scripts/p5.sh plan checks it is an SSO role.
  authentication_mode                      = "API"
  enable_cluster_creator_admin_permissions = true

  # Workloads get AWS access through EKS Pod Identity (identity.tf), so no IRSA: no IAM OIDC
  # provider for the cluster's issuer is created
  enable_irsa = false

  # Control-plane audit logs to CloudWatch (AU-2, AU-12), 1 day for a lab
  cluster_enabled_log_types              = ["api", "audit", "authenticator"]
  cloudwatch_log_group_retention_in_days = var.log_retention_days

  # Kubernetes Secrets envelope-encrypted with a KMS key the module creates (SC-28).
  # 7 days is the shortest deletion window: scripts/p5.sh leftovers reports it.
  create_kms_key                  = true
  kms_key_deletion_window_in_days = 7
  enable_kms_key_rotation         = true
  cluster_encryption_config       = { resources = ["secrets"] }

  vpc_id     = aws_vpc.eks.id
  subnet_ids = aws_subnet.public[*].id

  cluster_addons = {
    coredns = {
      addon_version = var.addon_versions["coredns"]
    }
    kube-proxy = {
      addon_version = var.addon_versions["kube-proxy"]
    }
    vpc-cni = {
      addon_version  = var.addon_versions["vpc-cni"]
      before_compute = true
      # Without this, NetworkPolicy objects are accepted but nothing enforces them
      configuration_values = jsonencode({ enableNetworkPolicy = "true" })
    }
    # Pod Identity: the collector and Kyverno get AWS permissions per service account (identity.tf)
    eks-pod-identity-agent = {
      addon_version  = var.addon_versions["eks-pod-identity-agent"]
      before_compute = true
    }
  }

  eks_managed_node_groups = {
    system = {
      ami_type            = "AL2023_x86_64_STANDARD"
      ami_release_version = var.node_ami_release_version
      instance_types      = [var.node_instance_type]
      capacity_type       = "ON_DEMAND"

      min_size     = var.node_count
      max_size     = var.node_count
      desired_size = var.node_count

      # Encrypted gp3 root volume
      block_device_mappings = {
        root = {
          device_name = "/dev/xvda"
          ebs = {
            volume_size           = var.node_disk_gib
            volume_type           = "gp3"
            encrypted             = true
            delete_on_termination = true
          }
        }
      }

      # IMDSv2 only, and hop limit 1 so pods can't reach the node's credentials
      metadata_options = {
        http_endpoint               = "enabled"
        http_tokens                 = "required"
        http_put_response_hop_limit = 1
      }

      # SSM: Inspector scans the nodes through the SSM agent (they are fleet members too), and it
      # is the break-glass shell; there is no SSH key. Workloads get nothing from this role.
      iam_role_additional_policies = {
        ssm = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
      }

      # The risk context the findings Lambda reads from the instance tags (as in Phase 1).
      # PatchGroup k8s-nodes: fixed by a node group AMI update, not Patch Manager.
      launch_template_tags = {
        Name        = "${var.cluster_name}-node"
        PatchGroup  = "k8s-nodes"
        Criticality = "medium"
        Exposure    = "internal"
      }
    }
  }

  # The node group waits for Inspector, so its first scan starts with the nodes (README issue 21)
  depends_on = [aws_inspector2_enabler.this]
}

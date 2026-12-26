###############################################################################
# EKS Pod Identity: one IAM role per service account, nothing on the node role.
#   collector (pp-collector/trivy-collector): PUT the Trivy snapshot to s3://<intel>/trivy/ only
#   kyverno (admission + reports controllers): read the app image, its signature referrers and the
#   cosign public key (KMS GetPublicKey; signing.tf)
###############################################################################

data "aws_iam_policy_document" "pod_identity_trust" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
    # Only this account's clusters (the association itself picks the cluster and service account)
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

# --- collector --------------------------------------------------------------------------
resource "aws_iam_role" "collector" {
  name               = "${var.cluster_name}-collector"
  description        = "Pod Identity: the Trivy report collector CronJob may only upload its snapshot"
  assume_role_policy = data.aws_iam_policy_document.pod_identity_trust.json
}

resource "aws_iam_role_policy" "collector" {
  name = "put-trivy-snapshot"
  role = aws_iam_role.collector.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "PutSnapshot"
      Effect   = "Allow"
      Action   = ["s3:PutObject"]
      Resource = "${module.findings.intel_bucket_arn}/trivy/${var.cluster_name}/*"
    }]
  })
}

resource "aws_eks_pod_identity_association" "collector" {
  cluster_name    = module.eks.cluster_name
  namespace       = var.collector_namespace
  service_account = "trivy-collector"
  role_arn        = aws_iam_role.collector.arn
}

# --- kyverno ----------------------------------------------------------------------------
resource "aws_iam_role" "kyverno" {
  name               = "${var.cluster_name}-kyverno"
  description        = "Pod Identity: Kyverno reads the app image and its cosign signature and attestation"
  assume_role_policy = data.aws_iam_policy_document.pod_identity_trust.json
}

resource "aws_iam_role_policy" "kyverno" {
  name = "read-app-image-signatures"
  role = aws_iam_role.kyverno.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadImageAndSignatures"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:BatchGetImage",
          "ecr:GetDownloadUrlForLayer",
          "ecr:DescribeImages",
          "ecr:ListImages",
          "ecr:ListImageReferrers", # cosign 3 stores signatures and attestations as OCI referrers
        ]
        Resource = aws_ecr_repository.app.arn
      },
      {
        Sid      = "CosignPublicKey" # verify only: Sign is not here
        Effect   = "Allow"
        Action   = ["kms:GetPublicKey", "kms:DescribeKey"]
        Resource = aws_kms_key.cosign.arn
      },
      {
        Sid      = "RegistryLogin" # has no resource-level permissions
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_eks_pod_identity_association" "kyverno" {
  for_each        = toset(["kyverno-admission-controller", "kyverno-reports-controller"])
  cluster_name    = module.eks.cluster_name
  namespace       = "kyverno"
  service_account = each.key
  role_arn        = aws_iam_role.kyverno.arn
}

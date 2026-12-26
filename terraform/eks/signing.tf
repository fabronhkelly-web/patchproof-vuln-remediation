###############################################################################
# cosign signing key (Phase 5): KMS, not keyless. The owner chose it (2026-12-26) so no public
# transparency log (Rekor) ever holds an entry naming this account's registry. An asymmetric
# ECC P-256 key: the private half never leaves KMS.
#   - CI (patchproof-github-ci, OIDC, main branch only) may Sign, through this key policy only;
#   - Kyverno reads the public key (GetPublicKey) with its Pod Identity role (identity.tf).
# Signed with cosign --key awskms:///alias/patchproof-k8s-cosign and a signing config with no
# transparency log; Kyverno verifies with the same KMS URI and insecureIgnoreTlog (no log exists).
# Destroyed with the stack: a 7-day deletion wait, then the signatures can no longer be verified.
###############################################################################

data "aws_iam_role" "github_ci" {
  name = "patchproof-github-ci" # the bootstrap stack's CI role; read here, never managed here
}

resource "aws_kms_key" "cosign" {
  # checkov:skip=CKV_AWS_7:Asymmetric (SIGN_VERIFY) keys cannot be rotated by KMS; the key lives for one lab run
  description              = "PatchProof Phase 5: cosign image signing (k8s-image workflow)"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # The account administers the key and may delegate through IAM policies (Kyverno's role)
        Sid       = "AccountAdmin"
        Effect    = "Allow"
        Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CiSigns"
        Effect    = "Allow"
        Principal = { AWS = data.aws_iam_role.github_ci.arn }
        Action    = ["kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"]
        Resource  = "*"
      },
    ]
  })
}

resource "aws_kms_alias" "cosign" {
  name          = "alias/${var.cluster_name}-cosign"
  target_key_id = aws_kms_key.cosign.key_id
}

###############################################################################
# ECR repository for the k8s app + Amazon Inspector (EC2 and ECR), as in Phase 1
# (terraform/fleet/scanning.tf). Inspector scans the image in ECR and the two nodes.
###############################################################################

resource "aws_ecr_repository" "app" {
  #checkov:skip=CKV_AWS_136:AES-256 (AWS managed) is enough for a public sample image; a CMK adds cost and key-policy work
  name                 = var.ecr_repository
  image_tag_mutability = "IMMUTABLE" # a tag never points at a different image
  force_delete         = true        # teardown empties the repository

  # Overridden by the registry's enhanced scanning below; kept so the intent is visible here
  image_scanning_configuration {
    scan_on_push = true
  }

  # The image's risk context, read by the findings Lambda for Inspector's ECR findings; the Trivy
  # findings from the cluster get the same values (deploy/collector). PatchGroup k8s-rebuild:
  # fixed by rebuilding the image and rolling it out through Argo CD, not by Patch Manager.
  tags = {
    PatchGroup  = "k8s-rebuild"
    Criticality = "high"
    Exposure    = "internal" # no load balancer, no ingress: reached only by port-forward
  }
}

resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the 10 newest images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 10 }
      action       = { type = "expire" }
    }]
  })
}

# Registry-wide: enhanced (Inspector) scanning, on push and continuously, for PatchProof
# repositories only. Destroying it puts the registry back to BASIC.
resource "aws_ecr_registry_scanning_configuration" "enhanced" {
  scan_type = "ENHANCED"

  rule {
    scan_frequency = "CONTINUOUS_SCAN"
    repository_filter {
      filter      = "${var.name}-*"
      filter_type = "WILDCARD"
    }
  }

  depends_on = [aws_inspector2_enabler.this]
}

# Inspector was off again after Phase 4's teardown; this stack turns EC2 and ECR scanning on
# and its destroy turns them off (15 minutes allowed, README issue 3).
resource "aws_inspector2_enabler" "this" {
  account_ids    = [local.account_id]
  resource_types = ["EC2", "ECR"]

  timeouts {
    delete = "15m"
  }
}

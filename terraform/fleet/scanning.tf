###############################################################################
# ECR repository + Amazon Inspector (EC2 and ECR enhanced scanning)
###############################################################################

# --- ECR ----------------------------------------------------------------------
resource "aws_ecr_repository" "app" {
  #checkov:skip=CKV_AWS_136:AES-256 (AWS managed) is enough for a public sample image; a CMK adds cost and key-policy work
  name                 = var.ecr_repository
  image_tag_mutability = "IMMUTABLE" # CI tags by commit; a tag never points at a different image
  force_delete         = true        # teardown empties the repository

  # Overridden by the registry's enhanced scanning below; kept so the intent is visible here
  image_scanning_configuration {
    scan_on_push = true
  }

  # The image's risk context, read by the findings Lambda (ECR images carry no tags of their own).
  # PatchGroup "image-rebuild": the image is fixed by rebuilding it, not by Patch Manager.
  tags = {
    PatchGroup  = "image-rebuild"
    Criticality = "high"
    Exposure    = "internet"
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
# repositories only. Destroying this resource puts the registry back to BASIC, which is
# what the account had before this project.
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

# --- Amazon Inspector ---------------------------------------------------------
# Inspector was DISABLED in this account before PatchProof (checked 2026-12-23), so this
# project owns turning it on, and `terraform destroy` turns EC2 and ECR scanning off again.
# EC2 instances are scanned through the SSM agent; findings go to the default EventBridge bus.
resource "aws_inspector2_enabler" "this" {
  account_ids    = [local.account_id]
  resource_types = ["EC2", "ECR"]

  # Disabling Inspector stays IN_PROGRESS for longer than the provider's 5-minute default
  # (the first Phase 1 teardown timed out; the rerun found it done). Allow 15 minutes.
  timeouts {
    delete = "15m"
  }
}

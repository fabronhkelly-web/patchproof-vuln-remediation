###############################################################################
# Phase 3: SSM Patch Manager baselines, one per OS family in the fleet.
#
# Each baseline approves SECURITY updates of every severity. Approval delay: 0 days,
# because this is a lab that must patch today. Production would set a delay (7 days is
# common for non-KEV patches) so a bad vendor update is caught by others first, and
# would rely on the KEV/Critical SLAs to override it when an exploit is in the wild.
#
# Registered to patch groups canary, prod and tools through the instances' PatchGroup
# tag. There are no maintenance windows: the Jenkins pipeline decides when to patch
# (canary first, then prod), and the tools group is patched by scripts/p3.sh.
###############################################################################

locals {
  patch_groups = ["canary", "prod", "tools"]

  # approval_filters: key -> values. Patch Manager's filter keys differ by OS.
  patch_baselines = {
    al2023 = {
      operating_system = "AMAZON_LINUX_2023"
      description      = "PatchProof AL2023: security updates of every severity, approved immediately"
      approve_days     = 0
      filters = {
        CLASSIFICATION = ["Security"]
        SEVERITY       = ["Critical", "Important", "Medium", "Low"]
      }
      approved_patches                     = []
      approved_patches_enable_non_security = false
    }
    # Ubuntu packages carry no release dates, so Patch Manager does not support an approval
    # delay here (approve_after_days must be left out). With enable_non_security off, only
    # updates from the -security pocket are approved; PRIORITY lists every priority.
    ubuntu = {
      operating_system = "UBUNTU"
      description      = "PatchProof Ubuntu 22.04/24.04: security-pocket updates of every priority"
      approve_days     = null
      filters = {
        PRIORITY = ["Required", "Important", "Standard", "Optional", "Extra"]
      }
      # Exception, kernel only: Ubuntu can publish a kernel that fixes KEV CVEs to -updates
      # before -security (build #5: 6.8.0-1076 in jammy-updates, -security stopped at 1073, 3 KEV
      # CVEs left on pp-prod-ubuntu22). These meta packages are approved from every pocket; the
      # versioned kernel packages come in as their dependencies. Nothing else leaves -security.
      approved_patches                     = ["linux-aws", "linux-image-aws", "linux-headers-aws"]
      approved_patches_enable_non_security = true
    }
    rhel9 = {
      operating_system = "REDHAT_ENTERPRISE_LINUX"
      description      = "PatchProof RHEL 9: security errata of every severity, approved immediately"
      approve_days     = 0
      filters = {
        CLASSIFICATION = ["Security"]
        SEVERITY       = ["Critical", "Important", "Moderate", "Low"]
      }
      approved_patches                     = []
      approved_patches_enable_non_security = false
    }
  }

  # every (baseline, patch group) pair
  patch_group_registrations = {
    for pair in setproduct(keys(local.patch_baselines), local.patch_groups) :
    "${pair[0]}-${pair[1]}" => { baseline = pair[0], group = pair[1] }
  }
}

resource "aws_ssm_patch_baseline" "security" {
  for_each = local.patch_baselines

  name             = "${var.name}-${each.key}-security"
  description      = each.value.description
  operating_system = each.value.operating_system

  approved_patches                     = each.value.approved_patches
  approved_patches_enable_non_security = each.value.approved_patches_enable_non_security

  approval_rule {
    approve_after_days  = each.value.approve_days
    compliance_level    = "HIGH"
    enable_non_security = false

    dynamic "patch_filter" {
      for_each = each.value.filters
      content {
        key    = patch_filter.key
        values = patch_filter.value
      }
    }
  }
}

resource "aws_ssm_patch_group" "fleet" {
  for_each = local.patch_group_registrations

  baseline_id = aws_ssm_patch_baseline.security[each.value.baseline].id
  patch_group = each.value.group
}

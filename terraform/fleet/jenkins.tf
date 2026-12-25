###############################################################################
# Phase 3: the Jenkins server (pp-tools-jenkins, patch group "tools").
#
# Jenkins runs in Docker on one fleet instance, listens on 127.0.0.1:8080 only and is
# reached through SSM port forwarding: the security group still has no inbound rules.
# The pipeline calls AWS with this instance role (no stored AWS keys) and reads the
# Jenkinsfile from the public repository (no GitHub token).
#
# The admin password is NOT a Terraform resource: Terraform refreshes a SecureString's
# value into its state. The host generates it on first boot into the SecureString
# /patchproof/jenkins/admin-password; scripts/p3.sh down deletes it.
###############################################################################

locals {
  project_tag          = "patchproof-vuln-remediation" # default_tags Project value
  jenkins_password_ssm = "/${var.name}/jenkins/admin-password"
  ssm_documents        = ["AWS-RunPatchBaseline", "AWS-ApplyAnsiblePlaybooks", "AWS-RunShellScript"]
  ec2_arn              = "arn:${local.partition}:ec2:${var.region}"

  jenkins_user_data = templatefile("${path.module}/templates/jenkins_user_data.sh.tftpl", {
    region           = var.region
    name             = "pp-tools-jenkins"
    ecr_registry     = split("/", aws_ecr_repository.jenkins.repository_url)[0]
    ecr_repository   = aws_ecr_repository.jenkins.name
    password_param   = local.jenkins_password_ssm
    artifacts_bucket = aws_s3_bucket.artifacts.bucket
    intel_bucket     = aws_s3_bucket.intel.bucket
    findings_table   = aws_dynamodb_table.findings.name
  })
}

# --- ECR repository for the Jenkins image ------------------------------------------
resource "aws_ecr_repository" "jenkins" {
  #checkov:skip=CKV_AWS_136:AES-256 (AWS managed) is enough for a public Jenkins image plus public plugins
  name                 = var.jenkins_ecr_repository
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true # enhanced (Inspector) scanning applies: the registry rule matches patchproof-*
  }

  # Risk context for the findings Lambda. A patch group of its own, so the Jenkins image's
  # units never merge with the app image's units (both are Debian 13).
  tags = {
    PatchGroup  = "image-rebuild-jenkins"
    Criticality = "high"
    Exposure    = "internal"
  }
}

resource "aws_ecr_lifecycle_policy" "jenkins" {
  repository = aws_ecr_repository.jenkins.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the 5 newest images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 5 }
      action       = { type = "expire" }
    }]
  })
}

# --- Instance role -------------------------------------------------------------------
resource "aws_iam_role" "jenkins" {
  name        = "${var.name}-jenkins"
  description = "PatchProof Jenkins server: SSM-managed, and the remediation pipeline's only AWS identity"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Jenkins is a fleet member too: Session Manager, Inspector scanning, Patch Manager
resource "aws_iam_role_policy_attachment" "jenkins_ssm_core" {
  role       = aws_iam_role.jenkins.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "jenkins" {
  name = "${var.name}-jenkins"
  role = aws_iam_role.jenkins.name
}

resource "aws_iam_role_policy" "jenkins" {
  name = "remediation-pipeline"
  role = aws_iam_role.jenkins.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      # --- Run Command: three documents, canary and prod only (never tools: Jenkins never patches itself)
      {
        Sid      = "SendCommandDocuments"
        Effect   = "Allow"
        Action   = ["ssm:SendCommand"]
        Resource = [for d in local.ssm_documents : "arn:${local.partition}:ssm:${var.region}::document/${d}"]
      },
      {
        Sid      = "SendCommandFleetCanaryProd"
        Effect   = "Allow"
        Action   = ["ssm:SendCommand"]
        Resource = "${local.ec2_arn}:${local.account_id}:instance/*"
        Condition = {
          StringEquals = {
            "ssm:resourceTag/Project"    = local.project_tag
            "ssm:resourceTag/PatchGroup" = ["canary", "prod"]
          }
        }
      },
      {
        # Read-only calls with no resource-level permissions
        Sid    = "ReadCommandsAndNodes"
        Effect = "Allow"
        Action = [
          "ssm:GetCommandInvocation",
          "ssm:ListCommandInvocations",
          "ssm:ListCommands",
          "ssm:DescribeInstanceInformation",
          "ssm:DescribeInstancePatchStates",
          "ssm:DescribeInstancePatches",
          "ssm:ListAssociations",
        ]
        Resource = "*"
      },
      {
        # Ask Inspector's inventory association to run now after a patch, instead of waiting
        # up to 30 minutes for its schedule (Inspector rescans when the inventory changes)
        Sid      = "RefreshInventoryNow"
        Effect   = "Allow"
        Action   = ["ssm:StartAssociationsOnce"]
        Resource = "arn:${local.partition}:ssm:${var.region}:${local.account_id}:association/*"
      },
      # --- Pre-patch AMIs
      {
        Sid      = "PrePatchImageOfFleetInstance"
        Effect   = "Allow"
        Action   = ["ec2:CreateImage"]
        Resource = "${local.ec2_arn}:${local.account_id}:instance/*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/Project"    = local.project_tag
            "aws:ResourceTag/PatchGroup" = ["canary", "prod"]
          }
        }
      },
      {
        Sid      = "PrePatchImageMustBeTagged"
        Effect   = "Allow"
        Action   = ["ec2:CreateImage"]
        Resource = ["${local.ec2_arn}::image/*", "${local.ec2_arn}::snapshot/*"]
        Condition = {
          StringEquals = {
            "aws:RequestTag/Project" = local.project_tag
            "aws:RequestTag/Purpose" = "prepatch"
          }
        }
      },
      {
        Sid    = "TagOnlyWhatItCreates"
        Effect = "Allow"
        Action = ["ec2:CreateTags"]
        Resource = [
          "${local.ec2_arn}::image/*",
          "${local.ec2_arn}::snapshot/*",
          "${local.ec2_arn}:${local.account_id}:replace-root-volume-task/*",
        ]
        Condition = {
          StringEquals = { "ec2:CreateAction" = ["CreateImage", "CreateReplaceRootVolumeTask"] }
        }
      },
      # --- Rollback: replace the root volume from a pre-patch AMI (same instance ID, tags and state)
      {
        Sid      = "RollbackFleetInstance"
        Effect   = "Allow"
        Action   = ["ec2:CreateReplaceRootVolumeTask"]
        Resource = "${local.ec2_arn}:${local.account_id}:instance/*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/Project"    = local.project_tag
            "aws:ResourceTag/PatchGroup" = ["canary", "prod"]
          }
        }
      },
      {
        Sid      = "RollbackOnlyToPrePatchImage"
        Effect   = "Allow"
        Action   = ["ec2:CreateReplaceRootVolumeTask"]
        Resource = "${local.ec2_arn}::image/*"
        Condition = {
          StringEquals = { "aws:ResourceTag/Purpose" = "prepatch", "aws:ResourceTag/Project" = local.project_tag }
        }
      },
      {
        # The task also names the instance's current root volume and creates a task resource
        Sid    = "RollbackVolumeAndTask"
        Effect = "Allow"
        Action = ["ec2:CreateReplaceRootVolumeTask"]
        Resource = [
          "${local.ec2_arn}:${local.account_id}:volume/*",
          "${local.ec2_arn}::snapshot/*",
          "${local.ec2_arn}:${local.account_id}:replace-root-volume-task/*",
        ]
      },
      {
        Sid    = "DescribeEc2"
        Effect = "Allow"
        Action = [
          "ec2:DescribeInstances",
          "ec2:DescribeInstanceStatus",
          "ec2:DescribeImages",
          "ec2:DescribeSnapshots",
          "ec2:DescribeVolumes",
          "ec2:DescribeReplaceRootVolumeTasks",
          "ec2:DescribeTags",
        ]
        Resource = "*"
      },
      # --- Read the findings: Inspector, the findings table, the units file
      {
        Sid      = "ReadInspector"
        Effect   = "Allow"
        Action   = ["inspector2:ListFindings", "inspector2:ListCoverage", "inspector2:ListFindingAggregations"]
        Resource = "*"
      },
      {
        Sid      = "ReadFindingsTable"
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:Query", "dynamodb:GetItem", "dynamodb:DescribeTable"]
        Resource = [aws_dynamodb_table.findings.arn, "${aws_dynamodb_table.findings.arn}/index/*"]
      },
      {
        Sid      = "ReadUnits"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "${aws_s3_bucket.intel.arn}/units/*"
      },
      {
        Sid       = "ListUnits"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = aws_s3_bucket.intel.arn
        Condition = { StringLike = { "s3:prefix" = ["units/*"] } }
      },
      # --- Evidence: read and write the artifacts bucket (no deletes)
      {
        Sid      = "Evidence"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "${aws_s3_bucket.artifacts.arn}/*"
      },
      # approve re-reads the plan by the version ID saved at the change request, so the plan
      # that runs is exactly the one shown at the gate (a GET with versionId is GetObjectVersion)
      {
        Sid      = "PlanByVersion"
        Effect   = "Allow"
        Action   = ["s3:GetObjectVersion"]
        Resource = "${aws_s3_bucket.artifacts.arn}/runs/*"
      },
      {
        Sid      = "ListEvidence"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetBucketLocation"]
        Resource = aws_s3_bucket.artifacts.arn
      },
      # --- Its own image and its own admin password
      {
        Sid      = "EcrLogin"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      },
      {
        Sid      = "PullJenkinsImage"
        Effect   = "Allow"
        Action   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability", "ecr:DescribeImages"]
        Resource = aws_ecr_repository.jenkins.arn
      },
      {
        Sid      = "OwnAdminPassword"
        Effect   = "Allow"
        Action   = ["ssm:GetParameter", "ssm:PutParameter"]
        Resource = "arn:${local.partition}:ssm:${var.region}:${local.account_id}:parameter${local.jenkins_password_ssm}"
      },
    ]
  })
}

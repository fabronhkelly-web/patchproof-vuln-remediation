###############################################################################
# The fleet: small EC2 instances managed only through SSM.
# No key pair, no inbound rules, IMDSv2 only, encrypted EBS.
###############################################################################

locals {
  instances = { for k, v in var.instances : k => v if var.include_rhel || v.os != "rhel9" }

  web_app = file("${path.module}/../../app/fleet/pp_web.py")
}

# Read each pinned AMI back from EC2 so the outputs show its real name and date
data "aws_ami" "pinned" {
  for_each           = toset([for v in local.instances : v.ami])
  owners             = ["amazon", "099720109477", "309956199498"] # Amazon, Canonical, Red Hat
  include_deprecated = true

  filter {
    name   = "image-id"
    values = [each.value]
  }
}

# --- Instance role: Systems Manager only -------------------------------------
resource "aws_iam_role" "instance" {
  name        = "${var.name}-fleet-instance"
  description = "PatchProof fleet instances: SSM management (Inspector scans through SSM)"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "instance" {
  name = "${var.name}-fleet-instance"
  role = aws_iam_role.instance.name
}

# --- Instances ----------------------------------------------------------------
resource "aws_instance" "fleet" {
  #checkov:skip=CKV_AWS_88:Public IPv4 for outbound only (no NAT gateway, saves $0.045/h); the security group has no inbound rules
  #checkov:skip=CKV_AWS_126:Detailed monitoring costs extra; 5-minute metrics are enough for a lab fleet
  for_each = local.instances

  ami                         = each.value.ami
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.fleet.id
  vpc_security_group_ids      = [aws_security_group.fleet.id]
  iam_instance_profile        = aws_iam_instance_profile.instance.name
  associate_public_ip_address = true # outbound only, see network.tf
  ebs_optimized               = true
  # No key_name on purpose: there is no SSH key for these instances.

  user_data_replace_on_change = true
  user_data = templatefile("${path.module}/templates/user_data.sh.tftpl", {
    os       = each.value.os
    name     = each.key
    region   = var.region
    app_b64  = base64encode(local.web_app)
    app_port = 8080
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 10
    encrypted             = true
    delete_on_termination = true
  }

  tags = {
    Name        = each.key
    OS          = each.value.os
    PatchGroup  = each.value.patch_group
    Criticality = each.value.criticality
    Exposure    = each.value.exposure
    AmiDate     = each.value.ami_date
  }

  volume_tags = {
    Name = each.key
  }

  lifecycle {
    precondition {
      condition     = data.aws_ami.pinned[each.value.ami].name == each.value.ami_name
      error_message = "AMI ${each.value.ami} is not ${each.value.ami_name}: check variables.tf."
    }
  }

  # Launch only after Inspector's EC2 scanning is ENABLED (the enabler's create waits for it).
  # Inspector discovers an instance when it launches: in the Phase 2 rebuild the instances were
  # launched 8-10 s after `inspector2 enable`, while EC2 was still ENABLING, and Inspector never
  # took them into coverage (README issue 21).
  depends_on = [aws_route_table_association.fleet, aws_inspector2_enabler.this]
}

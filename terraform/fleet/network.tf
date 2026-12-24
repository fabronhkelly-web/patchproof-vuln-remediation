###############################################################################
# Network: the cheapest design that SSM can reach and that can still download
# patches in Phase 3.
#
# One public subnet in one AZ. Each instance gets a public IPv4 address for
# OUTBOUND traffic only (SSM, Inspector, OS package repositories). There are
# zero inbound rules, so nothing on the internet can open a connection to it.
#
# Hourly cost (us-east-1): public IPv4 $0.005 per instance = $0.025/h for 5.
# Alternatives considered:
#   private subnet + NAT gateway:            $0.045/h + $0.005 EIP + data
#   private subnet + SSM interface endpoints: 3 x $0.01/h = $0.03/h, and Ubuntu
#     and RHEL still could not reach their package mirrors without a NAT gateway
# The S3 gateway endpoint is free and keeps Amazon Linux repo traffic (served from
# S3) on the AWS network.
###############################################################################

resource "aws_vpc" "fleet" {
  #checkov:skip=CKV2_AWS_11:Flow logs skipped in Phase 1 to keep cost down; there is no inbound path to log
  cidr_block           = "10.30.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${var.name}-vpc" }
}

# The VPC's default security group: strip every rule so nothing can use it by accident.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.fleet.id
  tags   = { Name = "${var.name}-default-locked" }
}

resource "aws_subnet" "fleet" {
  vpc_id                  = aws_vpc.fleet.id
  cidr_block              = "10.30.0.0/24" # 251 addresses: room for the Phase 3 Jenkins server and more
  availability_zone_id    = var.availability_zone_id
  map_public_ip_on_launch = false # set per instance, explicitly
  tags                    = { Name = "${var.name}-fleet-public-egress-only" }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.fleet.id
  tags   = { Name = "${var.name}-igw" }
}

resource "aws_route_table" "fleet" {
  vpc_id = aws_vpc.fleet.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
  tags = { Name = "${var.name}-fleet-rt" }
}

resource "aws_route_table_association" "fleet" {
  subnet_id      = aws_subnet.fleet.id
  route_table_id = aws_route_table.fleet.id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.fleet.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.fleet.id]
  tags              = { Name = "${var.name}-s3-gateway" }
}

# Fleet security group: NO ingress rules at all. No SSH, no app port, nothing.
# Egress only to the ports that SSM, Inspector and package repositories use.
resource "aws_security_group" "fleet" {
  name        = "${var.name}-fleet-no-inbound"
  description = "PatchProof fleet: no inbound access; managed only through Systems Manager"
  vpc_id      = aws_vpc.fleet.id
  tags        = { Name = "${var.name}-fleet-no-inbound" }
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.fleet.id
  description       = "HTTPS: SSM, Inspector, ECR, package repositories"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "http" {
  security_group_id = aws_security_group.fleet.id
  description       = "HTTP: Ubuntu package mirrors (packages are signed and checked by apt)"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

###############################################################################
# Network: the same call as Phase 1 (terraform/fleet/network.tf), made again for EKS.
#
# Two public subnets (EKS needs two AZs). Nodes get a public IPv4 address for OUTBOUND
# traffic only: image pulls (ECR, Docker Hub, ghcr.io for the Trivy DB), the EKS API, SSM
# and Inspector. Nothing on the internet can open a connection to a node: the node security
# group (made by the EKS module) admits only the cluster security group and the other node,
# and there is no load balancer (Argo CD is reached with kubectl port-forward).
#
# Hourly cost (us-east-1): public IPv4 $0.005 x 2 nodes = $0.010/h.
# Alternatives considered:
#   private subnets + one NAT gateway: $0.045/h + $0.045/GB processed (each scan job pulls the
#     ~80 MB Trivy DB, every node pulls every image) + $0.005 for its Elastic IP
#   private subnets + interface endpoints (ecr.api, ecr.dkr, sts, eks, ec2, ssm, logs ...):
#     7+ x 2 AZs x $0.01/h = $0.14/h, and Docker Hub and ghcr.io would still need a NAT gateway
# The S3 gateway endpoint is free and keeps ECR layer downloads (served from S3) on AWS's network.
###############################################################################

resource "aws_vpc" "eks" {
  #checkov:skip=CKV2_AWS_11:Flow logs skipped to keep cost down, as in Phase 1; there is no inbound path from the internet to log
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true # EKS nodes register by private DNS name
  tags                 = { Name = "${var.cluster_name}-vpc" }
}

# The VPC's default security group: strip every rule so nothing can use it by accident.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.eks.id
  tags   = { Name = "${var.cluster_name}-default-locked" }
}

resource "aws_subnet" "public" {
  #checkov:skip=CKV_AWS_130:Managed node groups in a public subnet need auto-assigned public IPs for egress (no NAT gateway); the node security group has no internet ingress
  count                   = length(var.availability_zone_ids)
  vpc_id                  = aws_vpc.eks.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 4, count.index) # /20: room for pod IPs (VPC CNI)
  availability_zone_id    = var.availability_zone_ids[count.index]
  map_public_ip_on_launch = true
  tags = {
    Name                                        = "${var.cluster_name}-public-egress-only-${count.index}"
    "kubernetes.io/cluster/${var.cluster_name}" = "shared"
  }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.eks.id
  tags   = { Name = "${var.cluster_name}-igw" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.eks.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
  tags = { Name = "${var.cluster_name}-public-rt" }
}

resource "aws_route_table_association" "public" {
  count          = length(aws_subnet.public)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.eks.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.public.id]
  tags              = { Name = "${var.cluster_name}-s3-gateway" }
}

"""
Terraform/OpenTofu Infrastructure Generator — DistroKid SRE Platform POC.

Generates modular Terraform HCL for AWS EKS, EC2 autoscaling groups,
RDS, S3, VPC, and IAM — with cost tagging enforcement and policy-as-code.
"""
from __future__ import annotations
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Environment(Enum):
    PRODUCTION = "production"
    STAGING    = "staging"
    DEVELOPMENT = "development"


class InstanceClass(Enum):
    GENERAL_PURPOSE   = "general_purpose"
    COMPUTE_OPTIMISED = "compute_optimised"
    MEMORY_OPTIMISED  = "memory_optimised"


@dataclass
class RequiredTags:
    environment: str
    team: str
    cost_centre: str
    project: str
    managed_by: str = "terraform"

    def to_dict(self) -> dict[str, str]:
        return {
            "Environment": self.environment,
            "Team": self.team,
            "CostCentre": self.cost_centre,
            "Project": self.project,
            "ManagedBy": self.managed_by,
        }


@dataclass
class VPCConfig:
    name: str
    cidr: str
    availability_zones: list[str]
    private_subnets: list[str]
    public_subnets: list[str]
    enable_nat_gateway: bool = True
    single_nat_gateway: bool = False  # use multiple for HA


@dataclass
class EKSNodeGroup:
    name: str
    instance_types: list[str]
    min_size: int
    max_size: int
    desired_size: int
    capacity_type: str = "ON_DEMAND"  # or "SPOT"
    labels: dict[str, str] = field(default_factory=dict)


@dataclass
class EKSConfig:
    cluster_name: str
    kubernetes_version: str
    node_groups: list[EKSNodeGroup]
    private_endpoint: bool = True
    public_endpoint: bool = False
    cluster_log_types: list[str] = field(default_factory=lambda: [
        "api", "audit", "authenticator", "controllerManager", "scheduler"
    ])


@dataclass
class RDSConfig:
    identifier: str
    engine: str  # e.g. "postgres"
    engine_version: str
    instance_class: str
    allocated_storage: int
    multi_az: bool = True
    deletion_protection: bool = True
    backup_retention_days: int = 14
    performance_insights: bool = True


@dataclass
class S3BucketConfig:
    bucket_name: str
    versioning: bool = True
    lifecycle_expire_days: int = 365
    block_public_access: bool = True
    server_side_encryption: str = "AES256"


class TerraformModuleGenerator:
    """Generates modular Terraform HCL for DistroKid AWS infrastructure."""

    def generate_vpc_module(self, vpc: VPCConfig, tags: RequiredTags) -> str:
        azs = json.dumps(vpc.availability_zones)
        private_subnets = json.dumps(vpc.private_subnets)
        public_subnets = json.dumps(vpc.public_subnets)
        tags_hcl = json.dumps(tags.to_dict(), indent=4)

        return f'''module "vpc" {{
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.0"

  name = "{vpc.name}"
  cidr = "{vpc.cidr}"

  azs             = {azs}
  private_subnets = {private_subnets}
  public_subnets  = {public_subnets}

  enable_nat_gateway   = {str(vpc.enable_nat_gateway).lower()}
  single_nat_gateway   = {str(vpc.single_nat_gateway).lower()}
  enable_dns_hostnames = true
  enable_dns_support   = true

  # EKS-required subnet tags
  private_subnet_tags = {{
    "kubernetes.io/role/internal-elb"                    = "1"
    "kubernetes.io/cluster/{vpc.name}-eks"               = "shared"
  }}
  public_subnet_tags = {{
    "kubernetes.io/role/elb"                             = "1"
    "kubernetes.io/cluster/{vpc.name}-eks"               = "shared"
  }}

  tags = {tags_hcl}
}}'''

    def generate_eks_module(self, eks: EKSConfig, tags: RequiredTags) -> str:
        log_types = json.dumps(eks.cluster_log_types)
        tags_hcl = json.dumps(tags.to_dict(), indent=4)

        node_groups_hcl = ""
        for ng in eks.node_groups:
            instance_types = json.dumps(ng.instance_types)
            labels_hcl = json.dumps(ng.labels)
            node_groups_hcl += f'''
    {ng.name} = {{
      instance_types = {instance_types}
      capacity_type  = "{ng.capacity_type}"
      min_size       = {ng.min_size}
      max_size       = {ng.max_size}
      desired_size   = {ng.desired_size}
      labels         = {labels_hcl}

      update_config = {{
        max_unavailable_percentage = 33
      }}
    }}'''

        return f'''module "eks" {{
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.0"

  cluster_name    = "{eks.cluster_name}"
  cluster_version = "{eks.kubernetes_version}"

  cluster_endpoint_private_access = {str(eks.private_endpoint).lower()}
  cluster_endpoint_public_access  = {str(eks.public_endpoint).lower()}

  cluster_enabled_log_types = {log_types}

  vpc_id     = module.vpc.vpc_id
  subnet_ids = module.vpc.private_subnets

  eks_managed_node_groups = {{{node_groups_hcl}
  }}

  # IRSA
  enable_irsa = true

  # KMS encryption for secrets
  cluster_encryption_config = {{
    provider_key_arn = aws_kms_key.eks_secrets.arn
    resources        = ["secrets"]
  }}

  tags = {tags_hcl}
}}'''

    def generate_rds_module(self, rds: RDSConfig, tags: RequiredTags) -> str:
        tags_hcl = json.dumps(tags.to_dict(), indent=4)

        return f'''module "rds" {{
  source  = "terraform-aws-modules/rds/aws"
  version = "~> 6.0"

  identifier = "{rds.identifier}"

  engine               = "{rds.engine}"
  engine_version       = "{rds.engine_version}"
  instance_class       = "{rds.instance_class}"
  allocated_storage    = {rds.allocated_storage}
  storage_encrypted    = true

  multi_az               = {str(rds.multi_az).lower()}
  deletion_protection    = {str(rds.deletion_protection).lower()}
  backup_retention_period = {rds.backup_retention_days}
  skip_final_snapshot    = false
  final_snapshot_identifier = "{rds.identifier}-final"

  performance_insights_enabled = {str(rds.performance_insights).lower()}

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.rds.id]

  parameters = [
    {{
      name  = "log_min_duration_statement"
      value = "1000"
    }},
    {{
      name  = "log_connections"
      value = "1"
    }},
  ]

  tags = {tags_hcl}
}}'''

    def generate_s3_module(self, s3: S3BucketConfig, tags: RequiredTags) -> str:
        tags_hcl = json.dumps(tags.to_dict(), indent=4)

        return f'''module "s3_{s3.bucket_name.replace("-", "_")}" {{
  source  = "terraform-aws-modules/s3-bucket/aws"
  version = "~> 4.0"

  bucket = "{s3.bucket_name}"

  versioning = {{
    enabled = {str(s3.versioning).lower()}
  }}

  block_public_acls       = {str(s3.block_public_access).lower()}
  block_public_policy     = {str(s3.block_public_access).lower()}
  ignore_public_acls      = {str(s3.block_public_access).lower()}
  restrict_public_buckets = {str(s3.block_public_access).lower()}

  server_side_encryption_configuration = {{
    rule = {{
      apply_server_side_encryption_by_default = {{
        sse_algorithm = "{s3.server_side_encryption}"
      }}
    }}
  }}

  lifecycle_rule = [
    {{
      id      = "expire-old-versions"
      enabled = true
      noncurrent_version_expiration = {{
        days = {s3.lifecycle_expire_days}
      }}
    }}
  ]

  tags = {tags_hcl}
}}'''

    def generate_opa_policy(self) -> str:
        """Generate an OPA Rego policy enforcing required cost tags on all resources."""
        return '''package terraform.cost_tagging

# Required tags that ALL Terraform-managed resources must have
required_tags := {"Environment", "Team", "CostCentre", "Project", "ManagedBy"}

# Deny any resource that is missing required tags
deny[msg] {
    resource := input.resource_changes[_]
    resource.change.actions[_] == "create"
    provided_tags := {tag | resource.change.after.tags[tag]}
    missing := required_tags - provided_tags
    count(missing) > 0
    msg := sprintf(
        "Resource '%s' of type '%s' is missing required tags: %v",
        [resource.address, resource.type, missing]
    )
}

# Deny public S3 buckets
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_s3_bucket_public_access_block"
    resource.change.after.block_public_acls != true
    msg := sprintf(
        "S3 bucket '%s' must have block_public_acls = true",
        [resource.address]
    )
}

# Deny wide-open security group ingress rules
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_security_group_rule"
    resource.change.after.type == "ingress"
    resource.change.after.cidr_blocks[_] == "0.0.0.0/0"
    resource.change.after.from_port == 0
    resource.change.after.to_port == 0
    msg := sprintf(
        "Security group rule '%s' allows unrestricted ingress from 0.0.0.0/0 on all ports",
        [resource.address]
    )
}
'''

    def generate_terratest_module(self, cluster_name: str) -> str:
        """Generate a Go Terratest test stub for the EKS module."""
        return f'''package test

import (
    "testing"
    "github.com/gruntwork-io/terratest/modules/terraform"
    "github.com/gruntwork-io/terratest/modules/aws"
    "github.com/stretchr/testify/assert"
)

func TestEKSModuleDeploysSuccessfully(t *testing.T) {{
    t.Parallel()

    terraformOptions := terraform.WithDefaultRetryableErrors(t, &terraform.Options{{
        TerraformDir: "../modules/eks",
        Vars: map[string]interface{{}}{{
            "cluster_name":        "{cluster_name}-test",
            "kubernetes_version":  "1.29",
            "environment":         "test",
        }},
    }})

    defer terraform.Destroy(t, terraformOptions)
    terraform.InitAndApply(t, terraformOptions)

    clusterName := terraform.Output(t, terraformOptions, "cluster_name")
    assert.Equal(t, "{cluster_name}-test", clusterName)

    // Verify cluster is ACTIVE
    region := "eu-west-2"
    cluster := aws.GetEksCluster(t, region, clusterName)
    assert.Equal(t, "ACTIVE", cluster.Status)

    // Verify private endpoint is enabled
    assert.True(t, cluster.ResourcesVpcConfig.EndpointPrivateAccess)
    assert.False(t, cluster.ResourcesVpcConfig.EndpointPublicAccess)
}}
'''


class CheckovPolicyValidator:
    """Validates Terraform plans against OPA/Checkov security policies."""

    POLICIES = [
        {
            "id": "CKV_AWS_58",
            "check": "EKS Cluster should have Secrets Encryption enabled",
            "resource": "aws_eks_cluster",
            "attr": "encryption_config",
        },
        {
            "id": "CKV_AWS_65",
            "check": "EKS Cluster should have Private Endpoint enabled",
            "resource": "aws_eks_cluster",
            "attr": "endpoint_private_access",
        },
        {
            "id": "CKV2_AWS_5",
            "check": "Ensure that Security Groups are attached to another resource",
            "resource": "aws_security_group",
            "attr": "attached_resources",
        },
        {
            "id": "CKV_AWS_91",
            "check": "Ensure S3 bucket has access logging enabled",
            "resource": "aws_s3_bucket",
            "attr": "logging",
        },
        {
            "id": "CKV_AWS_18",
            "check": "Ensure S3 bucket has access control list (ACL) enabled",
            "resource": "aws_s3_bucket",
            "attr": "acl",
        },
    ]

    def validate_resource(self, resource_type: str, config: dict) -> list[dict]:
        """Simulate Checkov validation for a given resource config."""
        violations = []
        for policy in self.POLICIES:
            if policy["resource"] != resource_type:
                continue
            attr = policy["attr"]
            if attr not in config or not config[attr]:
                violations.append({
                    "check_id": policy["id"],
                    "check_type": "terraform",
                    "resource": resource_type,
                    "result": "FAILED",
                    "guideline": policy["check"],
                })
        return violations

    def generate_report(self, resources: list[dict]) -> dict:
        """Generate a Checkov-style validation report."""
        all_violations = []
        passed = 0
        for resource in resources:
            violations = self.validate_resource(
                resource.get("type", ""), resource.get("config", {})
            )
            if violations:
                all_violations.extend(violations)
            else:
                passed += 1

        total = len(resources)
        return {
            "summary": {
                "passed": passed,
                "failed": len(all_violations),
                "skipped": 0,
                "parsing_error": 0,
            },
            "results": {
                "passed_checks": [],
                "failed_checks": all_violations,
            },
            "checkov_version": "3.x",
        }


def create_distrokid_infrastructure() -> dict[str, str]:
    """Create the DistroKid AWS infrastructure configuration."""
    gen = TerraformModuleGenerator()

    tags = RequiredTags(
        environment="production",
        team="platform-engineering",
        cost_centre="PL-001",
        project="distrokid-platform",
    )

    vpc = VPCConfig(
        name="distrokid-platform",
        cidr="10.0.0.0/16",
        availability_zones=["eu-west-2a", "eu-west-2b", "eu-west-2c"],
        private_subnets=["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"],
        public_subnets=["10.0.101.0/24", "10.0.102.0/24", "10.0.103.0/24"],
        single_nat_gateway=False,
    )

    eks = EKSConfig(
        cluster_name="distrokid-platform-eks",
        kubernetes_version="1.29",
        private_endpoint=True,
        public_endpoint=False,
        node_groups=[
            EKSNodeGroup(
                name="general",
                instance_types=["m5.xlarge", "m5.2xlarge"],
                min_size=3, max_size=15, desired_size=5,
                labels={"role": "general", "environment": "production"},
            ),
            EKSNodeGroup(
                name="spot-workers",
                instance_types=["m5.large", "m5.xlarge", "m4.xlarge"],
                min_size=0, max_size=20, desired_size=3,
                capacity_type="SPOT",
                labels={"role": "batch", "spot": "true"},
            ),
        ],
    )

    rds = RDSConfig(
        identifier="distrokid-platform-db",
        engine="postgres",
        engine_version="15.4",
        instance_class="db.r6g.xlarge",
        allocated_storage=100,
        multi_az=True,
        backup_retention_days=14,
        performance_insights=True,
    )

    s3_artifacts = S3BucketConfig(
        bucket_name="distrokid-platform-artifacts",
        versioning=True,
        lifecycle_expire_days=365,
    )

    return {
        "vpc.tf": gen.generate_vpc_module(vpc, tags),
        "eks.tf": gen.generate_eks_module(eks, tags),
        "rds.tf": gen.generate_rds_module(rds, tags),
        "s3.tf": gen.generate_s3_module(s3_artifacts, tags),
        "policies/required_tags.rego": gen.generate_opa_policy(),
        "test/eks_test.go": gen.generate_terratest_module("distrokid-platform-eks"),
    }

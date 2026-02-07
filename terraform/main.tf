# =============================================================================
# Cloud IAM Secure Access Architecture - Main Terraform Configuration
# =============================================================================
# Purpose: Orchestrates RBAC-based IAM security models, SSO, MFA, and 
#          token-based access across AWS hybrid cloud platforms
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.5"
    }
  }

  # Remote state configuration (uncomment for production)
  # backend "s3" {
  #   bucket         = "your-terraform-state-bucket"
  #   key            = "cloud-iam-secure-access/terraform.tfstate"
  #   region         = "us-east-1"
  #   encrypt        = true
  #   dynamodb_table = "terraform-state-lock"
  # }
}

# =============================================================================
# Provider Configuration
# =============================================================================

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "Cloud-IAM-Secure-Access"
      Environment = var.environment
      ManagedBy   = "Terraform"
      Owner       = var.owner
    }
  }
}

# Secondary region provider for disaster recovery
provider "aws" {
  alias  = "dr"
  region = var.dr_region

  default_tags {
    tags = {
      Project     = "Cloud-IAM-Secure-Access"
      Environment = var.environment
      ManagedBy   = "Terraform"
      Owner       = var.owner
    }
  }
}

# =============================================================================
# Data Sources
# =============================================================================

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

# =============================================================================
# Local Values
# =============================================================================

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.name

  # Common naming prefix
  name_prefix = "${var.project_name}-${var.environment}"

  # RBAC role configurations
  rbac_roles = {
    admin = {
      name                 = "${local.name_prefix}-admin-role"
      description          = "Administrative role with full access and MFA requirement"
      max_session_duration = 3600  # 1 hour
      require_mfa          = true
      trusted_services     = ["ec2.amazonaws.com"]
    }
    developer = {
      name                 = "${local.name_prefix}-developer-role"
      description          = "Developer role with limited production access"
      max_session_duration = 14400  # 4 hours
      require_mfa          = true
      trusted_services     = ["lambda.amazonaws.com", "codebuild.amazonaws.com"]
    }
    readonly = {
      name                 = "${local.name_prefix}-readonly-role"
      description          = "Read-only access for auditing and monitoring"
      max_session_duration = 28800  # 8 hours
      require_mfa          = false
      trusted_services     = []
    }
    security_auditor = {
      name                 = "${local.name_prefix}-security-auditor-role"
      description          = "Security audit role with CloudTrail and Config access"
      max_session_duration = 7200  # 2 hours
      require_mfa          = true
      trusted_services     = []
    }
  }
}

# =============================================================================
# Module: IAM Roles (RBAC)
# =============================================================================

module "iam_roles" {
  source = "./modules/iam-roles"

  name_prefix    = local.name_prefix
  account_id     = local.account_id
  environment    = var.environment
  rbac_roles     = local.rbac_roles
  
  # Cross-account access configuration
  trusted_account_ids = var.trusted_account_ids
  
  # Permission boundary
  permission_boundary_arn = module.iam_policies.permission_boundary_arn

  tags = var.tags
}

# =============================================================================
# Module: IAM Policies
# =============================================================================

module "iam_policies" {
  source = "./modules/iam-policies"

  name_prefix = local.name_prefix
  account_id  = local.account_id
  environment = var.environment
  
  # Policy configurations
  allowed_regions         = var.allowed_regions
  restricted_services     = var.restricted_services
  sensitive_resource_arns = var.sensitive_resource_arns

  tags = var.tags
}

# =============================================================================
# Module: Cognito (Token-Based Authentication)
# =============================================================================

module "cognito" {
  source = "./modules/cognito"

  name_prefix = local.name_prefix
  environment = var.environment

  # User pool configuration
  user_pool_name         = "${local.name_prefix}-user-pool"
  password_policy        = var.password_policy
  mfa_configuration      = var.mfa_configuration
  
  # App client settings
  callback_urls          = var.cognito_callback_urls
  logout_urls            = var.cognito_logout_urls
  
  # Token settings
  access_token_validity  = var.access_token_validity
  id_token_validity      = var.id_token_validity
  refresh_token_validity = var.refresh_token_validity

  # Lambda triggers for custom authentication
  enable_custom_auth_triggers = var.enable_custom_auth_triggers

  tags = var.tags
}

# =============================================================================
# Module: SSO (IAM Identity Center)
# =============================================================================

module "sso" {
  source = "./modules/sso"

  name_prefix = local.name_prefix
  environment = var.environment

  # SSO configuration
  enable_sso                = var.enable_sso
  sso_instance_arn         = var.sso_instance_arn
  identity_store_id        = var.identity_store_id
  
  # Permission sets
  permission_sets = var.sso_permission_sets
  
  # SAML provider configurations
  saml_providers = var.saml_providers

  tags = var.tags
}

# =============================================================================
# Module: MFA Enforcement
# =============================================================================

module "mfa" {
  source = "./modules/mfa"

  name_prefix = local.name_prefix
  account_id  = local.account_id
  environment = var.environment

  # MFA settings
  enforce_mfa_for_console     = var.enforce_mfa_for_console
  enforce_mfa_for_api         = var.enforce_mfa_for_api
  allowed_mfa_devices         = var.allowed_mfa_devices
  mfa_grace_period_hours      = var.mfa_grace_period_hours

  tags = var.tags
}

# =============================================================================
# CloudTrail for IAM Activity Logging
# =============================================================================

resource "aws_cloudtrail" "iam_audit" {
  name                          = "${local.name_prefix}-iam-audit-trail"
  s3_bucket_name               = aws_s3_bucket.audit_logs.id
  s3_key_prefix                = "iam-audit"
  include_global_service_events = true
  is_multi_region_trail        = true
  enable_log_file_validation   = true
  
  kms_key_id = aws_kms_key.audit_key.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.iam_audit.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.cloudtrail_cloudwatch.arn

  tags = merge(var.tags, {
    Name = "${local.name_prefix}-iam-audit-trail"
  })
}

# =============================================================================
# S3 Bucket for Audit Logs
# =============================================================================

resource "aws_s3_bucket" "audit_logs" {
  bucket        = "${local.name_prefix}-audit-logs-${local.account_id}"
  force_destroy = var.environment != "production"

  tags = merge(var.tags, {
    Name = "${local.name_prefix}-audit-logs"
  })
}

resource "aws_s3_bucket_versioning" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.audit_key.arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.audit_logs.arn
        Condition = {
          StringEquals = {
            "AWS:SourceArn" = "arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.name_prefix}-iam-audit-trail"
          }
        }
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.audit_logs.arn}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "AWS:SourceArn" = "arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.name_prefix}-iam-audit-trail"
          }
        }
      }
    ]
  })
}

# =============================================================================
# KMS Key for Encryption
# =============================================================================

resource "aws_kms_key" "audit_key" {
  description             = "KMS key for IAM audit logs encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "Enable IAM User Permissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:${local.partition}:iam::${local.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "Allow CloudTrail to encrypt logs"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action = [
          "kms:GenerateDataKey*",
          "kms:DescribeKey"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "AWS:SourceArn" = "arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.name_prefix}-iam-audit-trail"
          }
          StringLike = {
            "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:${local.partition}:cloudtrail:*:${local.account_id}:trail/*"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${local.name_prefix}-audit-key"
  })
}

resource "aws_kms_alias" "audit_key" {
  name          = "alias/${local.name_prefix}-audit-key"
  target_key_id = aws_kms_key.audit_key.key_id
}

# =============================================================================
# CloudWatch Log Group for IAM Audit
# =============================================================================

resource "aws_cloudwatch_log_group" "iam_audit" {
  name              = "/aws/cloudtrail/${local.name_prefix}-iam-audit"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.audit_key.arn

  tags = merge(var.tags, {
    Name = "${local.name_prefix}-iam-audit-logs"
  })
}

# =============================================================================
# IAM Role for CloudTrail to CloudWatch
# =============================================================================

resource "aws_iam_role" "cloudtrail_cloudwatch" {
  name = "${local.name_prefix}-cloudtrail-cloudwatch-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "cloudtrail_cloudwatch" {
  name = "${local.name_prefix}-cloudtrail-cloudwatch-policy"
  role = aws_iam_role.cloudtrail_cloudwatch.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "${aws_cloudwatch_log_group.iam_audit.arn}:*"
      }
    ]
  })
}

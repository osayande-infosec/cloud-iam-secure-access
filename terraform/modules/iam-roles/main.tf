# =============================================================================
# IAM Roles Module - RBAC Implementation
# =============================================================================

# -----------------------------------------------------------------------------
# Variables
# -----------------------------------------------------------------------------

variable "name_prefix" {
  description = "Prefix for resource names"
  type        = string
}

variable "account_id" {
  description = "AWS Account ID"
  type        = string
}

variable "environment" {
  description = "Environment name"
  type        = string
}

variable "rbac_roles" {
  description = "RBAC role configurations"
  type = map(object({
    name                 = string
    description          = string
    max_session_duration = number
    require_mfa          = bool
    trusted_services     = list(string)
  }))
}

variable "trusted_account_ids" {
  description = "List of trusted AWS account IDs for cross-account access"
  type        = list(string)
  default     = []
}

variable "permission_boundary_arn" {
  description = "ARN of the permission boundary policy"
  type        = string
}

variable "tags" {
  description = "Tags to apply to resources"
  type        = map(string)
  default     = {}
}

# -----------------------------------------------------------------------------
# Data Sources
# -----------------------------------------------------------------------------

data "aws_partition" "current" {}

# -----------------------------------------------------------------------------
# Admin Role - Full Administrative Access with MFA
# -----------------------------------------------------------------------------

resource "aws_iam_role" "admin" {
  name                 = var.rbac_roles["admin"].name
  description          = var.rbac_roles["admin"].description
  max_session_duration = var.rbac_roles["admin"].max_session_duration
  permissions_boundary = var.permission_boundary_arn

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      # Allow users from same account with MFA
      [{
        Effect = "Allow"
        Principal = {
          AWS = "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:root"
        }
        Action = "sts:AssumeRole"
        Condition = {
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
          NumericLessThan = {
            "aws:MultiFactorAuthAge" = "3600"
          }
        }
      }],
      # Allow cross-account access with MFA (if trusted accounts specified)
      [for account_id in var.trusted_account_ids : {
        Effect = "Allow"
        Principal = {
          AWS = "arn:${data.aws_partition.current.partition}:iam::${account_id}:root"
        }
        Action = "sts:AssumeRole"
        Condition = {
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
        }
      }]
    )
  })

  tags = merge(var.tags, {
    Name     = var.rbac_roles["admin"].name
    RoleType = "admin"
    MFARequired = "true"
  })
}

resource "aws_iam_role_policy_attachment" "admin_policy" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AdministratorAccess"
}

# Additional admin policy for sensitive operations
resource "aws_iam_role_policy" "admin_sensitive_operations" {
  name = "${var.name_prefix}-admin-sensitive-ops"
  role = aws_iam_role.admin.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowIAMManagement"
        Effect = "Allow"
        Action = [
          "iam:CreateRole",
          "iam:DeleteRole",
          "iam:AttachRolePolicy",
          "iam:DetachRolePolicy",
          "iam:PutRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:CreatePolicy",
          "iam:DeletePolicy",
          "iam:CreatePolicyVersion",
          "iam:DeletePolicyVersion"
        ]
        Resource = "*"
        Condition = {
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
        }
      },
      {
        Sid    = "AllowKMSManagement"
        Effect = "Allow"
        Action = [
          "kms:Create*",
          "kms:Delete*",
          "kms:Put*",
          "kms:Update*",
          "kms:Schedule*",
          "kms:Cancel*"
        ]
        Resource = "*"
        Condition = {
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
        }
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# Developer Role - Development Access with Limited Production
# -----------------------------------------------------------------------------

resource "aws_iam_role" "developer" {
  name                 = var.rbac_roles["developer"].name
  description          = var.rbac_roles["developer"].description
  max_session_duration = var.rbac_roles["developer"].max_session_duration
  permissions_boundary = var.permission_boundary_arn

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        Effect = "Allow"
        Principal = {
          AWS = "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:root"
        }
        Action = "sts:AssumeRole"
        Condition = var.rbac_roles["developer"].require_mfa ? {
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
        } : {}
      }],
      # Allow Lambda and CodeBuild services to assume this role
      length(var.rbac_roles["developer"].trusted_services) > 0 ? [{
        Effect = "Allow"
        Principal = {
          Service = var.rbac_roles["developer"].trusted_services
        }
        Action = "sts:AssumeRole"
      }] : []
    )
  })

  tags = merge(var.tags, {
    Name     = var.rbac_roles["developer"].name
    RoleType = "developer"
    MFARequired = tostring(var.rbac_roles["developer"].require_mfa)
  })
}

resource "aws_iam_role_policy" "developer_policy" {
  name = "${var.name_prefix}-developer-policy"
  role = aws_iam_role.developer.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EC2DevelopmentAccess"
        Effect = "Allow"
        Action = [
          "ec2:Describe*",
          "ec2:StartInstances",
          "ec2:StopInstances",
          "ec2:RebootInstances"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "ec2:ResourceTag/Environment" = ["dev", "staging"]
          }
        }
      },
      {
        Sid    = "S3DevelopmentAccess"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:DeleteObject",
          "s3:ListBucket"
        ]
        Resource = [
          "arn:${data.aws_partition.current.partition}:s3:::*-dev-*",
          "arn:${data.aws_partition.current.partition}:s3:::*-dev-*/*",
          "arn:${data.aws_partition.current.partition}:s3:::*-staging-*",
          "arn:${data.aws_partition.current.partition}:s3:::*-staging-*/*"
        ]
      },
      {
        Sid    = "LambdaFullAccess"
        Effect = "Allow"
        Action = [
          "lambda:*"
        ]
        Resource = [
          "arn:${data.aws_partition.current.partition}:lambda:*:${var.account_id}:function:*-dev-*",
          "arn:${data.aws_partition.current.partition}:lambda:*:${var.account_id}:function:*-staging-*"
        ]
      },
      {
        Sid    = "DynamoDBAccess"
        Effect = "Allow"
        Action = [
          "dynamodb:*"
        ]
        Resource = [
          "arn:${data.aws_partition.current.partition}:dynamodb:*:${var.account_id}:table/*-dev-*",
          "arn:${data.aws_partition.current.partition}:dynamodb:*:${var.account_id}:table/*-staging-*"
        ]
      },
      {
        Sid    = "CloudWatchLogsAccess"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogGroups",
          "logs:DescribeLogStreams",
          "logs:GetLogEvents"
        ]
        Resource = "*"
      },
      {
        Sid    = "CodeBuildAccess"
        Effect = "Allow"
        Action = [
          "codebuild:*"
        ]
        Resource = [
          "arn:${data.aws_partition.current.partition}:codebuild:*:${var.account_id}:project/*-dev-*",
          "arn:${data.aws_partition.current.partition}:codebuild:*:${var.account_id}:project/*-staging-*"
        ]
      },
      {
        Sid    = "ReadOnlyForEverything"
        Effect = "Allow"
        Action = [
          "ec2:Describe*",
          "s3:List*",
          "s3:Get*",
          "lambda:List*",
          "lambda:Get*",
          "dynamodb:Describe*",
          "dynamodb:List*",
          "rds:Describe*",
          "ecs:Describe*",
          "ecs:List*"
        ]
        Resource = "*"
      }
    ]
  })
}

# Deny production access for developers
resource "aws_iam_role_policy" "developer_deny_production" {
  name = "${var.name_prefix}-developer-deny-production"
  role = aws_iam_role.developer.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyProductionResourceModification"
        Effect = "Deny"
        Action = [
          "ec2:TerminateInstances",
          "ec2:DeleteVolume",
          "rds:DeleteDBInstance",
          "rds:DeleteDBCluster",
          "s3:DeleteBucket",
          "dynamodb:DeleteTable"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/Environment" = "production"
          }
        }
      },
      {
        Sid    = "DenyIAMModification"
        Effect = "Deny"
        Action = [
          "iam:Create*",
          "iam:Delete*",
          "iam:Update*",
          "iam:Put*",
          "iam:Attach*",
          "iam:Detach*"
        ]
        Resource = "*"
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# Read-Only Role - Audit and Monitoring
# -----------------------------------------------------------------------------

resource "aws_iam_role" "readonly" {
  name                 = var.rbac_roles["readonly"].name
  description          = var.rbac_roles["readonly"].description
  max_session_duration = var.rbac_roles["readonly"].max_session_duration
  permissions_boundary = var.permission_boundary_arn

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:root"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = merge(var.tags, {
    Name     = var.rbac_roles["readonly"].name
    RoleType = "readonly"
    MFARequired = "false"
  })
}

resource "aws_iam_role_policy_attachment" "readonly_policy" {
  role       = aws_iam_role.readonly.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/ReadOnlyAccess"
}

# Explicit deny for sensitive read operations
resource "aws_iam_role_policy" "readonly_deny_sensitive" {
  name = "${var.name_prefix}-readonly-deny-sensitive"
  role = aws_iam_role.readonly.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenySensitiveReads"
        Effect = "Deny"
        Action = [
          "secretsmanager:GetSecretValue",
          "ssm:GetParameter",
          "ssm:GetParameters",
          "kms:Decrypt",
          "s3:GetObject"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/Sensitivity" = "high"
          }
        }
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# Security Auditor Role - Compliance and Security Review
# -----------------------------------------------------------------------------

resource "aws_iam_role" "security_auditor" {
  name                 = var.rbac_roles["security_auditor"].name
  description          = var.rbac_roles["security_auditor"].description
  max_session_duration = var.rbac_roles["security_auditor"].max_session_duration
  permissions_boundary = var.permission_boundary_arn

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:root"
        }
        Action = "sts:AssumeRole"
        Condition = {
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name     = var.rbac_roles["security_auditor"].name
    RoleType = "security_auditor"
    MFARequired = "true"
  })
}

resource "aws_iam_role_policy_attachment" "security_auditor_audit" {
  role       = aws_iam_role.security_auditor.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy" "security_auditor_policy" {
  name = "${var.name_prefix}-security-auditor-policy"
  role = aws_iam_role.security_auditor.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "CloudTrailAccess"
        Effect = "Allow"
        Action = [
          "cloudtrail:Describe*",
          "cloudtrail:Get*",
          "cloudtrail:List*",
          "cloudtrail:LookupEvents"
        ]
        Resource = "*"
      },
      {
        Sid    = "ConfigAccess"
        Effect = "Allow"
        Action = [
          "config:Describe*",
          "config:Get*",
          "config:List*",
          "config:SelectResourceConfig"
        ]
        Resource = "*"
      },
      {
        Sid    = "GuardDutyAccess"
        Effect = "Allow"
        Action = [
          "guardduty:Get*",
          "guardduty:List*",
          "guardduty:Describe*"
        ]
        Resource = "*"
      },
      {
        Sid    = "SecurityHubAccess"
        Effect = "Allow"
        Action = [
          "securityhub:Get*",
          "securityhub:List*",
          "securityhub:Describe*"
        ]
        Resource = "*"
      },
      {
        Sid    = "IAMAccessAnalyzer"
        Effect = "Allow"
        Action = [
          "access-analyzer:Get*",
          "access-analyzer:List*"
        ]
        Resource = "*"
      },
      {
        Sid    = "InspectorAccess"
        Effect = "Allow"
        Action = [
          "inspector2:Get*",
          "inspector2:List*",
          "inspector2:Describe*"
        ]
        Resource = "*"
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# Outputs
# -----------------------------------------------------------------------------

output "admin_role_arn" {
  description = "ARN of the admin role"
  value       = aws_iam_role.admin.arn
}

output "admin_role_name" {
  description = "Name of the admin role"
  value       = aws_iam_role.admin.name
}

output "developer_role_arn" {
  description = "ARN of the developer role"
  value       = aws_iam_role.developer.arn
}

output "developer_role_name" {
  description = "Name of the developer role"
  value       = aws_iam_role.developer.name
}

output "readonly_role_arn" {
  description = "ARN of the read-only role"
  value       = aws_iam_role.readonly.arn
}

output "readonly_role_name" {
  description = "Name of the read-only role"
  value       = aws_iam_role.readonly.name
}

output "security_auditor_role_arn" {
  description = "ARN of the security auditor role"
  value       = aws_iam_role.security_auditor.arn
}

output "security_auditor_role_name" {
  description = "Name of the security auditor role"
  value       = aws_iam_role.security_auditor.name
}

output "role_assumption_commands" {
  description = "AWS CLI commands to assume each role"
  value = {
    admin = "aws sts assume-role --role-arn ${aws_iam_role.admin.arn} --role-session-name admin-session --serial-number <MFA_DEVICE_ARN> --token-code <MFA_CODE>"
    developer = "aws sts assume-role --role-arn ${aws_iam_role.developer.arn} --role-session-name developer-session"
    readonly = "aws sts assume-role --role-arn ${aws_iam_role.readonly.arn} --role-session-name readonly-session"
    security_auditor = "aws sts assume-role --role-arn ${aws_iam_role.security_auditor.arn} --role-session-name auditor-session --serial-number <MFA_DEVICE_ARN> --token-code <MFA_CODE>"
  }
}

# =============================================================================
# MFA Module - Multi-Factor Authentication Enforcement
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

variable "enforce_mfa_for_console" {
  description = "Enforce MFA for console access"
  type        = bool
  default     = true
}

variable "enforce_mfa_for_api" {
  description = "Enforce MFA for API access"
  type        = bool
  default     = true
}

variable "allowed_mfa_devices" {
  description = "Allowed MFA device types"
  type        = list(string)
  default     = ["virtual", "hardware"]
}

variable "mfa_grace_period_hours" {
  description = "Grace period for MFA enrollment"
  type        = number
  default     = 24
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
# Local Values
# -----------------------------------------------------------------------------

locals {
  # MFA device type conditions for policies
  mfa_device_conditions = {
    virtual  = "arn:${data.aws_partition.current.partition}:iam::*:mfa/*"
    hardware = "arn:${data.aws_partition.current.partition}:iam::*:mfa/hardware-*"
    sms      = "arn:${data.aws_partition.current.partition}:iam::*:sms-mfa/*"
  }
}

# -----------------------------------------------------------------------------
# MFA Self-Management Policy
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "mfa_self_management" {
  name        = "${var.name_prefix}-mfa-self-management"
  description = "Allow users to manage their own MFA devices"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowViewAccountInfo"
        Effect = "Allow"
        Action = [
          "iam:GetAccountPasswordPolicy",
          "iam:GetAccountSummary",
          "iam:ListVirtualMFADevices",
          "iam:ListMFADeviceTags"
        ]
        Resource = "*"
      },
      {
        Sid    = "AllowManageOwnVirtualMFADevice"
        Effect = "Allow"
        Action = [
          "iam:CreateVirtualMFADevice",
          "iam:DeleteVirtualMFADevice"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:mfa/$${aws:username}"
      },
      {
        Sid    = "AllowManageOwnUserMFA"
        Effect = "Allow"
        Action = [
          "iam:EnableMFADevice",
          "iam:DeactivateMFADevice",
          "iam:ListMFADevices",
          "iam:ResyncMFADevice"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:user/$${aws:username}"
      },
      {
        Sid    = "AllowGetSessionToken"
        Effect = "Allow"
        Action = [
          "sts:GetSessionToken"
        ]
        Resource = "*"
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-mfa-self-management"
    Type = "MFA"
  })
}

# -----------------------------------------------------------------------------
# MFA Enforcement Policy - Console Access
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "mfa_enforce_console" {
  count = var.enforce_mfa_for_console ? 1 : 0

  name        = "${var.name_prefix}-mfa-enforce-console"
  description = "Enforce MFA for AWS Console access"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowMFAManagementWithoutMFA"
        Effect = "Allow"
        Action = [
          "iam:CreateVirtualMFADevice",
          "iam:EnableMFADevice",
          "iam:ResyncMFADevice",
          "iam:ListMFADevices",
          "iam:ListVirtualMFADevices",
          "iam:GetUser"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyAllExceptMFASetupWithoutMFA"
        Effect = "Deny"
        NotAction = [
          "iam:CreateVirtualMFADevice",
          "iam:EnableMFADevice",
          "iam:ListMFADevices",
          "iam:ListVirtualMFADevices",
          "iam:ResyncMFADevice",
          "iam:GetUser",
          "iam:ChangePassword",
          "iam:GetAccountPasswordPolicy",
          "sts:GetSessionToken",
          "sts:GetCallerIdentity"
        ]
        Resource = "*"
        Condition = {
          BoolIfExists = {
            "aws:MultiFactorAuthPresent" = "false"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-mfa-enforce-console"
    Type = "MFA"
  })
}

# -----------------------------------------------------------------------------
# MFA Enforcement Policy - API/CLI Access
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "mfa_enforce_api" {
  count = var.enforce_mfa_for_api ? 1 : 0

  name        = "${var.name_prefix}-mfa-enforce-api"
  description = "Enforce MFA for API and CLI access"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowSTSWithoutMFA"
        Effect = "Allow"
        Action = [
          "sts:GetSessionToken",
          "sts:GetCallerIdentity"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyProgrammaticAccessWithoutMFA"
        Effect = "Deny"
        NotAction = [
          "sts:GetSessionToken",
          "sts:GetCallerIdentity",
          "iam:ListMFADevices",
          "iam:ListVirtualMFADevices"
        ]
        Resource = "*"
        Condition = {
          BoolIfExists = {
            "aws:MultiFactorAuthPresent" = "false"
          }
          Bool = {
            "aws:ViaAWSService" = "false"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-mfa-enforce-api"
    Type = "MFA"
  })
}

# -----------------------------------------------------------------------------
# MFA Required for Sensitive Operations Policy
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "mfa_sensitive_operations" {
  name        = "${var.name_prefix}-mfa-sensitive-ops"
  description = "Require MFA for sensitive operations"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyIAMChangesWithoutMFA"
        Effect = "Deny"
        Action = [
          "iam:CreateUser",
          "iam:DeleteUser",
          "iam:CreateRole",
          "iam:DeleteRole",
          "iam:AttachUserPolicy",
          "iam:AttachRolePolicy",
          "iam:AttachGroupPolicy",
          "iam:PutUserPolicy",
          "iam:PutRolePolicy",
          "iam:PutGroupPolicy",
          "iam:CreatePolicy",
          "iam:DeletePolicy",
          "iam:CreatePolicyVersion",
          "iam:DeletePolicyVersion",
          "iam:CreateAccessKey",
          "iam:UpdateAccessKey",
          "iam:DeleteAccessKey"
        ]
        Resource = "*"
        Condition = {
          BoolIfExists = {
            "aws:MultiFactorAuthPresent" = "false"
          }
        }
      },
      {
        Sid    = "DenyKMSChangesWithoutMFA"
        Effect = "Deny"
        Action = [
          "kms:Create*",
          "kms:Delete*",
          "kms:Put*",
          "kms:Schedule*",
          "kms:Cancel*",
          "kms:Disable*",
          "kms:Enable*",
          "kms:Update*"
        ]
        Resource = "*"
        Condition = {
          BoolIfExists = {
            "aws:MultiFactorAuthPresent" = "false"
          }
        }
      },
      {
        Sid    = "DenySecurityServiceChangesWithoutMFA"
        Effect = "Deny"
        Action = [
          "guardduty:Delete*",
          "guardduty:Disable*",
          "guardduty:Archive*",
          "securityhub:Delete*",
          "securityhub:Disable*",
          "config:Delete*",
          "config:Stop*",
          "cloudtrail:Delete*",
          "cloudtrail:Stop*"
        ]
        Resource = "*"
        Condition = {
          BoolIfExists = {
            "aws:MultiFactorAuthPresent" = "false"
          }
        }
      },
      {
        Sid    = "DenyDestructiveActionsWithoutMFA"
        Effect = "Deny"
        Action = [
          "ec2:DeleteVpc",
          "ec2:DeleteSubnet",
          "ec2:DeleteSecurityGroup",
          "ec2:TerminateInstances",
          "rds:DeleteDBInstance",
          "rds:DeleteDBCluster",
          "s3:DeleteBucket",
          "dynamodb:DeleteTable"
        ]
        Resource = "*"
        Condition = {
          BoolIfExists = {
            "aws:MultiFactorAuthPresent" = "false"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-mfa-sensitive-ops"
    Type = "MFA"
  })
}

# -----------------------------------------------------------------------------
# MFA Age Enforcement Policy
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "mfa_age_enforcement" {
  name        = "${var.name_prefix}-mfa-age-enforcement"
  description = "Enforce MFA session age limits"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyActionsIfMFATooOld"
        Effect = "Deny"
        Action = [
          "iam:*",
          "kms:*",
          "organizations:*"
        ]
        Resource = "*"
        Condition = {
          NumericGreaterThan = {
            "aws:MultiFactorAuthAge" = "3600"  # 1 hour
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-mfa-age-enforcement"
    Type = "MFA"
  })
}

# -----------------------------------------------------------------------------
# IAM Group for MFA Enforcement
# -----------------------------------------------------------------------------

resource "aws_iam_group" "mfa_enforced_users" {
  name = "${var.name_prefix}-mfa-enforced-users"
}

resource "aws_iam_group_policy_attachment" "mfa_self_management" {
  group      = aws_iam_group.mfa_enforced_users.name
  policy_arn = aws_iam_policy.mfa_self_management.arn
}

resource "aws_iam_group_policy_attachment" "mfa_enforce_console" {
  count = var.enforce_mfa_for_console ? 1 : 0

  group      = aws_iam_group.mfa_enforced_users.name
  policy_arn = aws_iam_policy.mfa_enforce_console[0].arn
}

resource "aws_iam_group_policy_attachment" "mfa_enforce_api" {
  count = var.enforce_mfa_for_api ? 1 : 0

  group      = aws_iam_group.mfa_enforced_users.name
  policy_arn = aws_iam_policy.mfa_enforce_api[0].arn
}

resource "aws_iam_group_policy_attachment" "mfa_sensitive_ops" {
  group      = aws_iam_group.mfa_enforced_users.name
  policy_arn = aws_iam_policy.mfa_sensitive_operations.arn
}

# -----------------------------------------------------------------------------
# CloudWatch Alarm for MFA Status
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_metric_alarm" "users_without_mfa" {
  alarm_name          = "${var.name_prefix}-users-without-mfa"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "UsersWithoutMFA"
  namespace           = "${var.name_prefix}/IAM"
  period              = 86400  # Daily check
  statistic           = "Maximum"
  threshold           = 0
  alarm_description   = "Alert when users exist without MFA enabled"
  treat_missing_data  = "notBreaching"

  dimensions = {
    Environment = var.environment
  }

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-users-without-mfa-alarm"
  })
}

# -----------------------------------------------------------------------------
# Outputs
# -----------------------------------------------------------------------------

output "enforcement_enabled" {
  description = "MFA enforcement configuration"
  value = {
    console = var.enforce_mfa_for_console
    api     = var.enforce_mfa_for_api
  }
}

output "mfa_self_management_policy_arn" {
  description = "ARN of MFA self-management policy"
  value       = aws_iam_policy.mfa_self_management.arn
}

output "mfa_enforce_console_policy_arn" {
  description = "ARN of MFA console enforcement policy"
  value       = var.enforce_mfa_for_console ? aws_iam_policy.mfa_enforce_console[0].arn : null
}

output "mfa_enforce_api_policy_arn" {
  description = "ARN of MFA API enforcement policy"
  value       = var.enforce_mfa_for_api ? aws_iam_policy.mfa_enforce_api[0].arn : null
}

output "mfa_sensitive_operations_policy_arn" {
  description = "ARN of MFA sensitive operations policy"
  value       = aws_iam_policy.mfa_sensitive_operations.arn
}

output "mfa_enforced_group_name" {
  description = "Name of the MFA enforced users group"
  value       = aws_iam_group.mfa_enforced_users.name
}

output "mfa_enforced_group_arn" {
  description = "ARN of the MFA enforced users group"
  value       = aws_iam_group.mfa_enforced_users.arn
}

output "policy_document" {
  description = "MFA enforcement policy document for reference"
  value       = aws_iam_policy.mfa_enforce_console[0].policy
  sensitive   = true
}

output "mfa_setup_guide" {
  description = "Guide for setting up MFA"
  value = <<-EOT
    MFA Setup Guide:
    ================
    
    For Users:
    1. Sign in to the AWS Console
    2. Go to IAM > Users > Your User > Security credentials
    3. Click "Manage" next to "Assigned MFA device"
    4. Choose "Virtual MFA device" and follow the setup wizard
    5. Scan the QR code with an authenticator app (Google Authenticator, Authy, etc.)
    6. Enter two consecutive MFA codes to complete setup
    
    For CLI/API Access with MFA:
    1. Get session token: aws sts get-session-token --serial-number <MFA_ARN> --token-code <CODE>
    2. Export the temporary credentials
    3. Use the temporary credentials for API calls
    
    Recommended MFA Apps:
    - Google Authenticator
    - Microsoft Authenticator
    - Authy
    - 1Password
    - Duo Mobile
  EOT
}

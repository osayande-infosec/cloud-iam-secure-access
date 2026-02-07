# =============================================================================
# IAM Policies Module - Security Policies and Permission Boundaries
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

variable "allowed_regions" {
  description = "List of allowed AWS regions"
  type        = list(string)
}

variable "restricted_services" {
  description = "List of restricted AWS services"
  type        = list(string)
}

variable "sensitive_resource_arns" {
  description = "List of sensitive resource ARNs"
  type        = list(string)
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
data "aws_region" "current" {}

# -----------------------------------------------------------------------------
# Permission Boundary Policy
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "permission_boundary" {
  name        = "${var.name_prefix}-permission-boundary"
  description = "Permission boundary to prevent privilege escalation"
  
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowedServices"
        Effect = "Allow"
        Action = [
          "ec2:*",
          "s3:*",
          "lambda:*",
          "dynamodb:*",
          "rds:*",
          "ecs:*",
          "ecr:*",
          "logs:*",
          "cloudwatch:*",
          "sns:*",
          "sqs:*",
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:GenerateDataKey*",
          "kms:DescribeKey",
          "secretsmanager:GetSecretValue",
          "ssm:GetParameter*"
        ]
        Resource = "*"
      },
      {
        Sid    = "AllowIAMReadOnly"
        Effect = "Allow"
        Action = [
          "iam:Get*",
          "iam:List*",
          "iam:GenerateCredentialReport",
          "iam:GenerateServiceLastAccessedDetails"
        ]
        Resource = "*"
      },
      {
        Sid    = "AllowSelfManagement"
        Effect = "Allow"
        Action = [
          "iam:ChangePassword",
          "iam:CreateAccessKey",
          "iam:DeleteAccessKey",
          "iam:UpdateAccessKey",
          "iam:GetAccessKeyLastUsed",
          "iam:CreateVirtualMFADevice",
          "iam:DeleteVirtualMFADevice",
          "iam:EnableMFADevice",
          "iam:ResyncMFADevice",
          "iam:DeactivateMFADevice"
        ]
        Resource = [
          "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:user/$${aws:username}",
          "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:mfa/$${aws:username}"
        ]
      },
      {
        Sid    = "DenyPermissionBoundaryModification"
        Effect = "Deny"
        Action = [
          "iam:DeletePolicy",
          "iam:DeletePolicyVersion",
          "iam:CreatePolicyVersion",
          "iam:SetDefaultPolicyVersion"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:policy/${var.name_prefix}-permission-boundary"
      },
      {
        Sid    = "DenyBoundaryRemoval"
        Effect = "Deny"
        Action = [
          "iam:DeleteUserPermissionsBoundary",
          "iam:DeleteRolePermissionsBoundary"
        ]
        Resource = "*"
      },
      {
        Sid    = "DenyCreatingRolesWithoutBoundary"
        Effect = "Deny"
        Action = [
          "iam:CreateRole",
          "iam:CreateUser"
        ]
        Resource = "*"
        Condition = {
          StringNotEquals = {
            "iam:PermissionsBoundary" = "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:policy/${var.name_prefix}-permission-boundary"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-permission-boundary"
    Type = "PermissionBoundary"
  })
}

# -----------------------------------------------------------------------------
# MFA Enforcement Policy
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "mfa_enforcement" {
  name        = "${var.name_prefix}-mfa-enforcement"
  description = "Policy to enforce MFA for console and API access"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowViewAccountInfo"
        Effect = "Allow"
        Action = [
          "iam:GetAccountPasswordPolicy",
          "iam:GetAccountSummary",
          "iam:ListVirtualMFADevices"
        ]
        Resource = "*"
      },
      {
        Sid    = "AllowManageOwnPasswords"
        Effect = "Allow"
        Action = [
          "iam:ChangePassword",
          "iam:GetUser"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::*:user/$${aws:username}"
      },
      {
        Sid    = "AllowManageOwnAccessKeys"
        Effect = "Allow"
        Action = [
          "iam:CreateAccessKey",
          "iam:DeleteAccessKey",
          "iam:ListAccessKeys",
          "iam:UpdateAccessKey",
          "iam:GetAccessKeyLastUsed"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::*:user/$${aws:username}"
      },
      {
        Sid    = "AllowManageOwnSigningCertificates"
        Effect = "Allow"
        Action = [
          "iam:DeleteSigningCertificate",
          "iam:ListSigningCertificates",
          "iam:UpdateSigningCertificate",
          "iam:UploadSigningCertificate"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::*:user/$${aws:username}"
      },
      {
        Sid    = "AllowManageOwnSSHPublicKeys"
        Effect = "Allow"
        Action = [
          "iam:DeleteSSHPublicKey",
          "iam:GetSSHPublicKey",
          "iam:ListSSHPublicKeys",
          "iam:UpdateSSHPublicKey",
          "iam:UploadSSHPublicKey"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::*:user/$${aws:username}"
      },
      {
        Sid    = "AllowManageOwnGitCredentials"
        Effect = "Allow"
        Action = [
          "iam:CreateServiceSpecificCredential",
          "iam:DeleteServiceSpecificCredential",
          "iam:ListServiceSpecificCredentials",
          "iam:ResetServiceSpecificCredential",
          "iam:UpdateServiceSpecificCredential"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::*:user/$${aws:username}"
      },
      {
        Sid    = "AllowManageOwnVirtualMFADevice"
        Effect = "Allow"
        Action = [
          "iam:CreateVirtualMFADevice"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::*:mfa/*"
      },
      {
        Sid    = "AllowManageOwnUserMFA"
        Effect = "Allow"
        Action = [
          "iam:DeactivateMFADevice",
          "iam:EnableMFADevice",
          "iam:ListMFADevices",
          "iam:ResyncMFADevice"
        ]
        Resource = "arn:${data.aws_partition.current.partition}:iam::*:user/$${aws:username}"
      },
      {
        Sid    = "DenyAllExceptListedIfNoMFA"
        Effect = "Deny"
        NotAction = [
          "iam:CreateVirtualMFADevice",
          "iam:EnableMFADevice",
          "iam:GetUser",
          "iam:ChangePassword",
          "iam:GetAccountPasswordPolicy",
          "iam:ListMFADevices",
          "iam:ListVirtualMFADevices",
          "iam:ResyncMFADevice",
          "sts:GetSessionToken"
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
    Name = "${var.name_prefix}-mfa-enforcement"
    Type = "MFAEnforcement"
  })
}

# -----------------------------------------------------------------------------
# Region Restriction Policy
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "region_restriction" {
  name        = "${var.name_prefix}-region-restriction"
  description = "Policy to restrict actions to allowed regions"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DenyNonAllowedRegions"
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
        Condition = {
          StringNotEquals = {
            "aws:RequestedRegion" = var.allowed_regions
          }
          # Exclude global services
          "ForAnyValue:StringNotLike" = {
            "aws:PrincipalServiceName" = [
              "iam.amazonaws.com",
              "cloudfront.amazonaws.com",
              "waf.amazonaws.com",
              "route53.amazonaws.com",
              "organizations.amazonaws.com",
              "sts.amazonaws.com"
            ]
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-region-restriction"
    Type = "RegionRestriction"
  })
}

# -----------------------------------------------------------------------------
# Service Control Policy (SCP) - For Organizations
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "service_restriction" {
  name        = "${var.name_prefix}-service-restriction"
  description = "Policy to restrict access to specific AWS services"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DenyRestrictedServices"
        Effect   = "Deny"
        Action   = [for service in var.restricted_services : "${service}:*"]
        Resource = "*"
      },
      {
        Sid    = "DenyRootAccountUsage"
        Effect = "Deny"
        Action = "*"
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:PrincipalType" = "Root"
          }
        }
      },
      {
        Sid    = "DenyLeaveOrganization"
        Effect = "Deny"
        Action = [
          "organizations:LeaveOrganization"
        ]
        Resource = "*"
      },
      {
        Sid    = "ProtectCloudTrail"
        Effect = "Deny"
        Action = [
          "cloudtrail:DeleteTrail",
          "cloudtrail:StopLogging",
          "cloudtrail:UpdateTrail"
        ]
        Resource = "*"
        Condition = {
          StringNotLike = {
            "aws:PrincipalArn" = "arn:${data.aws_partition.current.partition}:iam::*:role/${var.name_prefix}-admin-role"
          }
        }
      },
      {
        Sid    = "ProtectConfigService"
        Effect = "Deny"
        Action = [
          "config:DeleteConfigurationRecorder",
          "config:DeleteDeliveryChannel",
          "config:StopConfigurationRecorder"
        ]
        Resource = "*"
        Condition = {
          StringNotLike = {
            "aws:PrincipalArn" = "arn:${data.aws_partition.current.partition}:iam::*:role/${var.name_prefix}-admin-role"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-service-restriction"
    Type = "ServiceRestriction"
  })
}

# -----------------------------------------------------------------------------
# Data Protection Policy
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "data_protection" {
  name        = "${var.name_prefix}-data-protection"
  description = "Policy to protect sensitive data resources"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "RequireEncryptionAtRest"
        Effect = "Deny"
        Action = [
          "s3:PutObject"
        ]
        Resource = "*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-server-side-encryption" = ["AES256", "aws:kms"]
          }
        }
      },
      {
        Sid    = "DenyUnencryptedTransport"
        Effect = "Deny"
        Action = "s3:*"
        Resource = "*"
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        Sid    = "RequireSSLForRDS"
        Effect = "Deny"
        Action = [
          "rds:CreateDBInstance",
          "rds:ModifyDBInstance"
        ]
        Resource = "*"
        Condition = {
          Bool = {
            "rds:StorageEncrypted" = "false"
          }
        }
      },
      {
        Sid    = "ProtectSensitiveResources"
        Effect = "Deny"
        Action = [
          "*:Delete*",
          "*:Remove*"
        ]
        Resource = length(var.sensitive_resource_arns) > 0 ? var.sensitive_resource_arns : ["arn:${data.aws_partition.current.partition}:s3:::never-match-bucket"]
        Condition = {
          StringNotLike = {
            "aws:PrincipalArn" = "arn:${data.aws_partition.current.partition}:iam::*:role/${var.name_prefix}-admin-role"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-data-protection"
    Type = "DataProtection"
  })
}

# -----------------------------------------------------------------------------
# Network Security Policy
# -----------------------------------------------------------------------------

resource "aws_iam_policy" "network_security" {
  name        = "${var.name_prefix}-network-security"
  description = "Policy for network security controls"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyPubliclyAccessibleRDS"
        Effect = "Deny"
        Action = [
          "rds:CreateDBInstance",
          "rds:ModifyDBInstance"
        ]
        Resource = "*"
        Condition = {
          Bool = {
            "rds:PubliclyAccessible" = "true"
          }
        }
      },
      {
        Sid    = "DenyOpenSecurityGroups"
        Effect = "Deny"
        Action = [
          "ec2:AuthorizeSecurityGroupIngress"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "ec2:IpRange" = "0.0.0.0/0"
          }
        }
      },
      {
        Sid    = "RequireVPCForLambda"
        Effect = "Deny"
        Action = [
          "lambda:CreateFunction",
          "lambda:UpdateFunctionConfiguration"
        ]
        Resource = "*"
        Condition = {
          Null = {
            "lambda:VpcIds" = "true"
          }
          StringEquals = {
            "aws:ResourceTag/RequireVPC" = "true"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-network-security"
    Type = "NetworkSecurity"
  })
}

# -----------------------------------------------------------------------------
# Outputs
# -----------------------------------------------------------------------------

output "permission_boundary_arn" {
  description = "ARN of the permission boundary policy"
  value       = aws_iam_policy.permission_boundary.arn
}

output "permission_boundary_name" {
  description = "Name of the permission boundary policy"
  value       = aws_iam_policy.permission_boundary.name
}

output "mfa_enforcement_policy_arn" {
  description = "ARN of the MFA enforcement policy"
  value       = aws_iam_policy.mfa_enforcement.arn
}

output "region_restriction_policy_arn" {
  description = "ARN of the region restriction policy"
  value       = aws_iam_policy.region_restriction.arn
}

output "service_restriction_policy_arn" {
  description = "ARN of the service restriction policy"
  value       = aws_iam_policy.service_restriction.arn
}

output "data_protection_policy_arn" {
  description = "ARN of the data protection policy"
  value       = aws_iam_policy.data_protection.arn
}

output "network_security_policy_arn" {
  description = "ARN of the network security policy"
  value       = aws_iam_policy.network_security.arn
}

output "all_policy_arns" {
  description = "Map of all policy ARNs"
  value = {
    permission_boundary = aws_iam_policy.permission_boundary.arn
    mfa_enforcement    = aws_iam_policy.mfa_enforcement.arn
    region_restriction = aws_iam_policy.region_restriction.arn
    service_restriction = aws_iam_policy.service_restriction.arn
    data_protection    = aws_iam_policy.data_protection.arn
    network_security   = aws_iam_policy.network_security.arn
  }
}

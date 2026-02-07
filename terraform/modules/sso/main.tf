# =============================================================================
# SSO Module - AWS IAM Identity Center Configuration
# =============================================================================

# -----------------------------------------------------------------------------
# Variables
# -----------------------------------------------------------------------------

variable "name_prefix" {
  description = "Prefix for resource names"
  type        = string
}

variable "environment" {
  description = "Environment name"
  type        = string
}

variable "enable_sso" {
  description = "Enable SSO configuration"
  type        = bool
  default     = true
}

variable "sso_instance_arn" {
  description = "ARN of the SSO instance"
  type        = string
  default     = ""
}

variable "identity_store_id" {
  description = "ID of the Identity Store"
  type        = string
  default     = ""
}

variable "permission_sets" {
  description = "Permission sets to create"
  type = map(object({
    name             = string
    description      = string
    session_duration = string
    managed_policies = list(string)
    inline_policy    = string
  }))
  default = {}
}

variable "saml_providers" {
  description = "SAML provider configurations"
  type = map(object({
    name               = string
    metadata_document  = string
    assume_role_policy = string
  }))
  default = {}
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
data "aws_caller_identity" "current" {}

# -----------------------------------------------------------------------------
# SSO Permission Sets
# -----------------------------------------------------------------------------

resource "aws_ssoadmin_permission_set" "permission_sets" {
  for_each = var.enable_sso && var.sso_instance_arn != "" ? var.permission_sets : {}

  name             = each.value.name
  description      = each.value.description
  instance_arn     = var.sso_instance_arn
  session_duration = each.value.session_duration

  tags = merge(var.tags, {
    Name = each.value.name
  })
}

# Attach managed policies to permission sets
resource "aws_ssoadmin_managed_policy_attachment" "managed_policies" {
  for_each = var.enable_sso && var.sso_instance_arn != "" ? {
    for pair in flatten([
      for ps_key, ps in var.permission_sets : [
        for policy_arn in ps.managed_policies : {
          key        = "${ps_key}-${replace(policy_arn, "/", "-")}"
          ps_key     = ps_key
          policy_arn = policy_arn
        }
      ]
    ]) : pair.key => pair
  } : {}

  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.permission_sets[each.value.ps_key].arn
  managed_policy_arn = each.value.policy_arn
}

# Attach inline policies to permission sets
resource "aws_ssoadmin_permission_set_inline_policy" "inline_policies" {
  for_each = var.enable_sso && var.sso_instance_arn != "" ? {
    for k, v in var.permission_sets : k => v if v.inline_policy != ""
  } : {}

  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.permission_sets[each.key].arn
  inline_policy      = each.value.inline_policy
}

# -----------------------------------------------------------------------------
# Default Permission Sets (Created when SSO is enabled but no custom sets)
# -----------------------------------------------------------------------------

resource "aws_ssoadmin_permission_set" "admin_access" {
  count = var.enable_sso && var.sso_instance_arn != "" && length(var.permission_sets) == 0 ? 1 : 0

  name             = "${var.name_prefix}-AdminAccess"
  description      = "Full administrative access with MFA requirement"
  instance_arn     = var.sso_instance_arn
  session_duration = "PT1H"

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-AdminAccess"
    Type = "SSO-PermissionSet"
  })
}

resource "aws_ssoadmin_permission_set" "developer_access" {
  count = var.enable_sso && var.sso_instance_arn != "" && length(var.permission_sets) == 0 ? 1 : 0

  name             = "${var.name_prefix}-DeveloperAccess"
  description      = "Developer access for non-production environments"
  instance_arn     = var.sso_instance_arn
  session_duration = "PT4H"

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-DeveloperAccess"
    Type = "SSO-PermissionSet"
  })
}

resource "aws_ssoadmin_permission_set" "readonly_access" {
  count = var.enable_sso && var.sso_instance_arn != "" && length(var.permission_sets) == 0 ? 1 : 0

  name             = "${var.name_prefix}-ReadOnlyAccess"
  description      = "Read-only access for auditing"
  instance_arn     = var.sso_instance_arn
  session_duration = "PT8H"

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-ReadOnlyAccess"
    Type = "SSO-PermissionSet"
  })
}

# Attach AWS managed policies to default permission sets
resource "aws_ssoadmin_managed_policy_attachment" "admin_policy" {
  count = var.enable_sso && var.sso_instance_arn != "" && length(var.permission_sets) == 0 ? 1 : 0

  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.admin_access[0].arn
  managed_policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AdministratorAccess"
}

resource "aws_ssoadmin_managed_policy_attachment" "developer_policy" {
  count = var.enable_sso && var.sso_instance_arn != "" && length(var.permission_sets) == 0 ? 1 : 0

  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.developer_access[0].arn
  managed_policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/PowerUserAccess"
}

resource "aws_ssoadmin_managed_policy_attachment" "readonly_policy" {
  count = var.enable_sso && var.sso_instance_arn != "" && length(var.permission_sets) == 0 ? 1 : 0

  instance_arn       = var.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.readonly_access[0].arn
  managed_policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/ReadOnlyAccess"
}

# -----------------------------------------------------------------------------
# SAML Identity Providers
# -----------------------------------------------------------------------------

resource "aws_iam_saml_provider" "saml_providers" {
  for_each = var.saml_providers

  name                   = each.value.name
  saml_metadata_document = each.value.metadata_document

  tags = merge(var.tags, {
    Name = each.value.name
    Type = "SAML-Provider"
  })
}

# Create roles for SAML federation
resource "aws_iam_role" "saml_roles" {
  for_each = var.saml_providers

  name = "${var.name_prefix}-saml-${each.key}-role"

  assume_role_policy = each.value.assume_role_policy != "" ? each.value.assume_role_policy : jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Federated = aws_iam_saml_provider.saml_providers[each.key].arn
        }
        Action = "sts:AssumeRoleWithSAML"
        Condition = {
          StringEquals = {
            "SAML:aud" = "https://signin.aws.amazon.com/saml"
          }
        }
      }
    ]
  })

  tags = merge(var.tags, {
    Name         = "${var.name_prefix}-saml-${each.key}-role"
    SAMLProvider = each.value.name
  })
}

# -----------------------------------------------------------------------------
# Example SAML Provider Configuration (Template)
# -----------------------------------------------------------------------------

# This provides a template for common IdP integrations

locals {
  # Example Okta SAML metadata URL template
  okta_metadata_template = <<-EOT
    <!-- Replace with actual SAML metadata from your identity provider -->
    <!-- For Okta: https://your-org.okta.com/app/YOUR_APP_ID/sso/saml/metadata -->
    <!-- For Azure AD: https://login.microsoftonline.com/YOUR_TENANT_ID/federationmetadata/2007-06/federationmetadata.xml -->
    <!-- For Ping Identity: Get from PingOne admin console -->
  EOT

  # SSO session settings
  sso_session_config = {
    admin = {
      duration     = "PT1H"   # 1 hour
      require_mfa  = true
      relay_state  = "https://console.aws.amazon.com/"
    }
    developer = {
      duration     = "PT4H"   # 4 hours
      require_mfa  = true
      relay_state  = "https://console.aws.amazon.com/"
    }
    readonly = {
      duration     = "PT8H"   # 8 hours
      require_mfa  = false
      relay_state  = "https://console.aws.amazon.com/cloudwatch"
    }
  }
}

# -----------------------------------------------------------------------------
# Outputs
# -----------------------------------------------------------------------------

output "portal_url" {
  description = "AWS SSO portal URL"
  value       = var.enable_sso && var.sso_instance_arn != "" ? "https://d-XXXXXXXXXX.awsapps.com/start" : null
}

output "permission_set_arns" {
  description = "ARNs of created permission sets"
  value = var.enable_sso && var.sso_instance_arn != "" ? merge(
    { for k, v in aws_ssoadmin_permission_set.permission_sets : k => v.arn },
    length(var.permission_sets) == 0 ? {
      admin_access     = try(aws_ssoadmin_permission_set.admin_access[0].arn, null)
      developer_access = try(aws_ssoadmin_permission_set.developer_access[0].arn, null)
      readonly_access  = try(aws_ssoadmin_permission_set.readonly_access[0].arn, null)
    } : {}
  ) : {}
}

output "saml_provider_arns" {
  description = "ARNs of SAML identity providers"
  value       = { for k, v in aws_iam_saml_provider.saml_providers : k => v.arn }
}

output "saml_role_arns" {
  description = "ARNs of SAML federated roles"
  value       = { for k, v in aws_iam_role.saml_roles : k => v.arn }
}

output "sso_configuration_guide" {
  description = "Guide for SSO configuration"
  value = <<-EOT
    SSO Configuration Guide:
    ========================
    
    1. Enable AWS IAM Identity Center in your AWS Organizations management account
    2. Configure your identity source (AWS, Active Directory, or External IdP)
    3. Update the sso_instance_arn and identity_store_id variables
    4. Create permission sets for your organization's access patterns
    5. Assign users/groups to permission sets for each AWS account
    
    For SAML federation:
    - Okta: Create SAML 2.0 app, export metadata
    - Azure AD: Create Enterprise Application, export federation metadata
    - Ping Identity: Configure SAML connection in PingOne
    
    Refer to docs/sso-setup.md for detailed instructions.
  EOT
}

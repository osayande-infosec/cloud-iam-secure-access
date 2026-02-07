# =============================================================================
# Cloud IAM Secure Access Architecture - Variables
# =============================================================================

# -----------------------------------------------------------------------------
# General Configuration
# -----------------------------------------------------------------------------

variable "project_name" {
  description = "Name of the project for resource naming"
  type        = string
  default     = "iam-secure-access"
}

variable "environment" {
  description = "Environment name (dev, staging, production)"
  type        = string
  validation {
    condition     = contains(["dev", "staging", "production"], var.environment)
    error_message = "Environment must be one of: dev, staging, production."
  }
}

variable "aws_region" {
  description = "Primary AWS region for deployment"
  type        = string
  default     = "us-east-1"
}

variable "dr_region" {
  description = "Disaster recovery AWS region"
  type        = string
  default     = "us-west-2"
}

variable "owner" {
  description = "Owner of the infrastructure"
  type        = string
  default     = "security-team"
}

variable "tags" {
  description = "Additional tags to apply to resources"
  type        = map(string)
  default     = {}
}

# -----------------------------------------------------------------------------
# IAM Role Configuration
# -----------------------------------------------------------------------------

variable "trusted_account_ids" {
  description = "List of AWS account IDs trusted for cross-account access"
  type        = list(string)
  default     = []
}

variable "allowed_regions" {
  description = "List of AWS regions where actions are allowed"
  type        = list(string)
  default     = ["us-east-1", "us-west-2", "eu-west-1"]
}

variable "restricted_services" {
  description = "List of AWS services that are restricted"
  type        = list(string)
  default     = ["aws-marketplace", "organizations"]
}

variable "sensitive_resource_arns" {
  description = "List of sensitive resource ARNs requiring additional protection"
  type        = list(string)
  default     = []
}

# -----------------------------------------------------------------------------
# Cognito Configuration (Token-Based Auth)
# -----------------------------------------------------------------------------

variable "password_policy" {
  description = "Password policy configuration for Cognito"
  type = object({
    minimum_length                   = number
    require_lowercase                = bool
    require_numbers                  = bool
    require_symbols                  = bool
    require_uppercase                = bool
    temporary_password_validity_days = number
  })
  default = {
    minimum_length                   = 14
    require_lowercase                = true
    require_numbers                  = true
    require_symbols                  = true
    require_uppercase                = true
    temporary_password_validity_days = 7
  }
}

variable "mfa_configuration" {
  description = "MFA configuration for Cognito (OFF, ON, OPTIONAL)"
  type        = string
  default     = "ON"
  validation {
    condition     = contains(["OFF", "ON", "OPTIONAL"], var.mfa_configuration)
    error_message = "MFA configuration must be one of: OFF, ON, OPTIONAL."
  }
}

variable "cognito_callback_urls" {
  description = "Allowed callback URLs for Cognito app client"
  type        = list(string)
  default     = ["https://localhost:3000/callback"]
}

variable "cognito_logout_urls" {
  description = "Allowed logout URLs for Cognito app client"
  type        = list(string)
  default     = ["https://localhost:3000/logout"]
}

variable "access_token_validity" {
  description = "Access token validity in minutes"
  type        = number
  default     = 60
}

variable "id_token_validity" {
  description = "ID token validity in minutes"
  type        = number
  default     = 60
}

variable "refresh_token_validity" {
  description = "Refresh token validity in days"
  type        = number
  default     = 30
}

variable "enable_custom_auth_triggers" {
  description = "Enable custom authentication Lambda triggers"
  type        = bool
  default     = false
}

# -----------------------------------------------------------------------------
# SSO Configuration
# -----------------------------------------------------------------------------

variable "enable_sso" {
  description = "Enable AWS IAM Identity Center (SSO) configuration"
  type        = bool
  default     = true
}

variable "sso_instance_arn" {
  description = "ARN of the IAM Identity Center instance"
  type        = string
  default     = ""
}

variable "identity_store_id" {
  description = "ID of the Identity Store associated with SSO"
  type        = string
  default     = ""
}

variable "sso_permission_sets" {
  description = "Map of SSO permission sets to create"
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
  description = "SAML provider configurations for external IdP federation"
  type = map(object({
    name                 = string
    metadata_document    = string
    assume_role_policy   = string
  }))
  default = {}
}

# -----------------------------------------------------------------------------
# MFA Configuration
# -----------------------------------------------------------------------------

variable "enforce_mfa_for_console" {
  description = "Enforce MFA for AWS Console access"
  type        = bool
  default     = true
}

variable "enforce_mfa_for_api" {
  description = "Enforce MFA for API/CLI access"
  type        = bool
  default     = true
}

variable "allowed_mfa_devices" {
  description = "Allowed MFA device types"
  type        = list(string)
  default     = ["virtual", "hardware", "sms"]
  validation {
    condition     = alltrue([for d in var.allowed_mfa_devices : contains(["virtual", "hardware", "sms"], d)])
    error_message = "Allowed MFA devices must be: virtual, hardware, or sms."
  }
}

variable "mfa_grace_period_hours" {
  description = "Grace period in hours for MFA enrollment"
  type        = number
  default     = 24
}

# -----------------------------------------------------------------------------
# Logging Configuration
# -----------------------------------------------------------------------------

variable "log_retention_days" {
  description = "Number of days to retain CloudWatch logs"
  type        = number
  default     = 365
  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1827, 3653], var.log_retention_days)
    error_message = "Log retention must be a valid CloudWatch Logs retention period."
  }
}

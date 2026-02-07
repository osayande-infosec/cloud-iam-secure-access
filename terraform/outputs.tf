# =============================================================================
# Cloud IAM Secure Access Architecture - Outputs
# =============================================================================

# -----------------------------------------------------------------------------
# IAM Role Outputs
# -----------------------------------------------------------------------------

output "admin_role_arn" {
  description = "ARN of the admin IAM role"
  value       = module.iam_roles.admin_role_arn
}

output "developer_role_arn" {
  description = "ARN of the developer IAM role"
  value       = module.iam_roles.developer_role_arn
}

output "readonly_role_arn" {
  description = "ARN of the read-only IAM role"
  value       = module.iam_roles.readonly_role_arn
}

output "security_auditor_role_arn" {
  description = "ARN of the security auditor IAM role"
  value       = module.iam_roles.security_auditor_role_arn
}

output "role_assumption_commands" {
  description = "AWS CLI commands to assume each role"
  value       = module.iam_roles.role_assumption_commands
}

# -----------------------------------------------------------------------------
# IAM Policy Outputs
# -----------------------------------------------------------------------------

output "permission_boundary_arn" {
  description = "ARN of the permission boundary policy"
  value       = module.iam_policies.permission_boundary_arn
}

output "mfa_enforcement_policy_arn" {
  description = "ARN of the MFA enforcement policy"
  value       = module.iam_policies.mfa_enforcement_policy_arn
}

output "region_restriction_policy_arn" {
  description = "ARN of the region restriction policy"
  value       = module.iam_policies.region_restriction_policy_arn
}

# -----------------------------------------------------------------------------
# Cognito Outputs
# -----------------------------------------------------------------------------

output "cognito_user_pool_id" {
  description = "ID of the Cognito User Pool"
  value       = module.cognito.user_pool_id
}

output "cognito_user_pool_arn" {
  description = "ARN of the Cognito User Pool"
  value       = module.cognito.user_pool_arn
}

output "cognito_user_pool_endpoint" {
  description = "Endpoint of the Cognito User Pool"
  value       = module.cognito.user_pool_endpoint
}

output "cognito_app_client_id" {
  description = "ID of the Cognito App Client"
  value       = module.cognito.app_client_id
}

output "cognito_identity_pool_id" {
  description = "ID of the Cognito Identity Pool"
  value       = module.cognito.identity_pool_id
}

output "cognito_domain" {
  description = "Cognito domain for hosted UI"
  value       = module.cognito.cognito_domain
}

output "oauth_endpoints" {
  description = "OAuth 2.0 endpoints for token-based authentication"
  value = {
    authorization = module.cognito.oauth_authorization_endpoint
    token         = module.cognito.oauth_token_endpoint
    userinfo      = module.cognito.oauth_userinfo_endpoint
    jwks          = module.cognito.oauth_jwks_endpoint
    logout        = module.cognito.oauth_logout_endpoint
  }
}

# -----------------------------------------------------------------------------
# SSO Outputs
# -----------------------------------------------------------------------------

output "sso_portal_url" {
  description = "AWS SSO portal URL"
  value       = var.enable_sso ? module.sso.portal_url : null
}

output "sso_permission_set_arns" {
  description = "ARNs of created SSO permission sets"
  value       = var.enable_sso ? module.sso.permission_set_arns : {}
}

output "saml_provider_arns" {
  description = "ARNs of SAML identity providers"
  value       = module.sso.saml_provider_arns
}

# -----------------------------------------------------------------------------
# MFA Outputs
# -----------------------------------------------------------------------------

output "mfa_enforcement_enabled" {
  description = "Whether MFA enforcement is enabled"
  value       = module.mfa.enforcement_enabled
}

output "mfa_policy_document" {
  description = "MFA enforcement policy document (for reference)"
  value       = module.mfa.policy_document
  sensitive   = true
}

# -----------------------------------------------------------------------------
# Audit & Compliance Outputs
# -----------------------------------------------------------------------------

output "cloudtrail_arn" {
  description = "ARN of the IAM audit CloudTrail"
  value       = aws_cloudtrail.iam_audit.arn
}

output "audit_log_bucket" {
  description = "Name of the S3 bucket storing audit logs"
  value       = aws_s3_bucket.audit_logs.id
}

output "audit_log_group" {
  description = "Name of the CloudWatch Log Group for IAM audit"
  value       = aws_cloudwatch_log_group.iam_audit.name
}

output "kms_key_arn" {
  description = "ARN of the KMS key for audit log encryption"
  value       = aws_kms_key.audit_key.arn
}

# -----------------------------------------------------------------------------
# Summary Output
# -----------------------------------------------------------------------------

output "deployment_summary" {
  description = "Summary of the IAM Secure Access deployment"
  value = {
    environment     = var.environment
    region          = var.aws_region
    account_id      = data.aws_caller_identity.current.account_id
    
    features_enabled = {
      sso_enabled      = var.enable_sso
      mfa_console      = var.enforce_mfa_for_console
      mfa_api          = var.enforce_mfa_for_api
      custom_auth      = var.enable_custom_auth_triggers
    }
    
    roles_created = [
      "admin",
      "developer", 
      "readonly",
      "security_auditor"
    ]
    
    compliance_features = [
      "CloudTrail logging enabled",
      "Log encryption enabled",
      "Permission boundaries applied",
      "MFA enforcement configured"
    ]
  }
}

# =============================================================================
# Production Environment Configuration
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  # Remote state for production environment
  # backend "s3" {
  #   bucket         = "your-terraform-state-bucket"
  #   key            = "cloud-iam-secure-access/production/terraform.tfstate"
  #   region         = "us-east-1"
  #   encrypt        = true
  #   dynamodb_table = "terraform-state-lock"
  # }
}

module "iam_secure_access" {
  source = "../../"

  # General Configuration
  project_name = "iam-secure-access"
  environment  = "production"
  aws_region   = "us-east-1"
  dr_region    = "us-west-2"
  owner        = "security-team"

  # IAM Configuration
  trusted_account_ids = []  # Add trusted account IDs for cross-account access
  allowed_regions     = ["us-east-1", "us-west-2", "eu-west-1"]
  restricted_services = ["aws-marketplace", "lightsail"]

  # Cognito Configuration
  password_policy = {
    minimum_length                   = 16
    require_lowercase                = true
    require_numbers                  = true
    require_symbols                  = true
    require_uppercase                = true
    temporary_password_validity_days = 1
  }

  mfa_configuration      = "ON"  # Mandatory MFA for production
  cognito_callback_urls  = ["https://app.yourdomain.com/callback"]
  cognito_logout_urls    = ["https://app.yourdomain.com/logout"]
  access_token_validity  = 30    # Shorter tokens for production
  id_token_validity      = 30
  refresh_token_validity = 7

  # SSO Configuration
  enable_sso        = true
  sso_instance_arn  = ""  # Set this to your IAM Identity Center instance ARN
  identity_store_id = ""  # Set this to your Identity Store ID

  # MFA Configuration
  enforce_mfa_for_console = true
  enforce_mfa_for_api     = true
  allowed_mfa_devices     = ["virtual", "hardware"]  # No SMS in production
  mfa_grace_period_hours  = 4

  # Logging Configuration
  log_retention_days = 365

  tags = {
    Environment      = "production"
    Project          = "IAM-Secure-Access"
    CostCenter       = "security"
    Compliance       = "SOC2,ISO27001"
    DataClassification = "confidential"
  }
}

# Outputs
output "deployment_summary" {
  value = module.iam_secure_access.deployment_summary
}

output "admin_role_arn" {
  value = module.iam_secure_access.admin_role_arn
}

output "developer_role_arn" {
  value = module.iam_secure_access.developer_role_arn
}

output "readonly_role_arn" {
  value = module.iam_secure_access.readonly_role_arn
}

output "cognito_user_pool_id" {
  value = module.iam_secure_access.cognito_user_pool_id
}

output "cloudtrail_arn" {
  value = module.iam_secure_access.cloudtrail_arn
}

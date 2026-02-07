# =============================================================================
# Development Environment Configuration
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  # Remote state for dev environment
  # backend "s3" {
  #   bucket         = "your-terraform-state-bucket"
  #   key            = "cloud-iam-secure-access/dev/terraform.tfstate"
  #   region         = "us-east-1"
  #   encrypt        = true
  #   dynamodb_table = "terraform-state-lock"
  # }
}

module "iam_secure_access" {
  source = "../../"

  # General Configuration
  project_name = "iam-secure-access"
  environment  = "dev"
  aws_region   = "us-east-1"
  dr_region    = "us-west-2"
  owner        = "security-team"

  # IAM Configuration
  trusted_account_ids = []  # Add trusted account IDs for cross-account access
  allowed_regions     = ["us-east-1", "us-west-2"]
  restricted_services = ["aws-marketplace"]

  # Cognito Configuration
  password_policy = {
    minimum_length                   = 12
    require_lowercase                = true
    require_numbers                  = true
    require_symbols                  = true
    require_uppercase                = true
    temporary_password_validity_days = 7
  }

  mfa_configuration      = "OPTIONAL"  # Less strict for dev
  cognito_callback_urls  = ["https://localhost:3000/callback", "http://localhost:3000/callback"]
  cognito_logout_urls    = ["https://localhost:3000/logout", "http://localhost:3000/logout"]
  access_token_validity  = 60
  id_token_validity      = 60
  refresh_token_validity = 30

  # SSO Configuration
  enable_sso        = false  # Enable when SSO instance is configured
  sso_instance_arn  = ""
  identity_store_id = ""

  # MFA Configuration
  enforce_mfa_for_console = false  # Less strict for dev
  enforce_mfa_for_api     = false
  allowed_mfa_devices     = ["virtual", "hardware"]
  mfa_grace_period_hours  = 48

  # Logging Configuration
  log_retention_days = 30

  tags = {
    Environment = "dev"
    Project     = "IAM-Secure-Access"
    CostCenter  = "development"
  }
}

# Outputs
output "deployment_summary" {
  value = module.iam_secure_access.deployment_summary
}

output "cognito_user_pool_id" {
  value = module.iam_secure_access.cognito_user_pool_id
}

output "oauth_endpoints" {
  value = module.iam_secure_access.oauth_endpoints
}

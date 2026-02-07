# Cloud IAM Secure Access Architecture

A comprehensive AWS-based Identity and Access Management (IAM) solution implementing RBAC security models, SSO, MFA, and token-based authentication for hybrid cloud platforms.

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    Cloud IAM Secure Access Architecture                      │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐                   │
│  │   Identity   │    │     SSO      │    │    Token     │                   │
│  │   Provider   │───▶│   Gateway    │───▶│   Service    │                   │
│  │  (Cognito)   │    │  (IAM IdC)   │    │   (OAuth2)   │                   │
│  └──────────────┘    └──────────────┘    └──────────────┘                   │
│         │                   │                   │                            │
│         ▼                   ▼                   ▼                            │
│  ┌──────────────────────────────────────────────────────────┐               │
│  │                    MFA Enforcement Layer                  │               │
│  │           (Virtual MFA / Hardware Token / SMS)            │               │
│  └──────────────────────────────────────────────────────────┘               │
│                              │                                               │
│         ┌────────────────────┼────────────────────┐                         │
│         ▼                    ▼                    ▼                          │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐                   │
│  │   Admin      │    │   Developer  │    │   ReadOnly   │                   │
│  │   Role       │    │    Role      │    │    Role      │                   │
│  │  (RBAC)      │    │   (RBAC)     │    │   (RBAC)     │                   │
│  └──────────────┘    └──────────────┘    └──────────────┘                   │
│         │                    │                    │                          │
│         └────────────────────┼────────────────────┘                         │
│                              ▼                                               │
│  ┌──────────────────────────────────────────────────────────┐               │
│  │              AWS Resources & Services                     │               │
│  │    ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐   │               │
│  │    │   EC2   │  │   S3    │  │   RDS   │  │ Lambda  │   │               │
│  │    └─────────┘  └─────────┘  └─────────┘  └─────────┘   │               │
│  └──────────────────────────────────────────────────────────┘               │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## 📁 Project Structure

```
cloud-iam-secure-access/
├── terraform/
│   ├── modules/
│   │   ├── iam-roles/          # RBAC role definitions
│   │   ├── iam-policies/       # Custom IAM policies
│   │   ├── cognito/            # User pool & identity pool
│   │   ├── sso/                # IAM Identity Center config
│   │   └── mfa/                # MFA enforcement
│   ├── environments/
│   │   ├── dev/
│   │   ├── staging/
│   │   └── production/
│   ├── main.tf
│   ├── variables.tf
│   └── outputs.tf
├── policies/
│   ├── rbac/                   # Role-based access policies
│   ├── scp/                    # Service control policies
│   └── permission-boundaries/  # Permission boundaries
├── scripts/
│   ├── setup-mfa.py           # MFA enrollment automation
│   ├── rotate-credentials.py  # Credential rotation
│   └── audit-access.py        # Access audit reports
├── docs/
│   ├── architecture.md
│   └── runbooks/
└── tests/
    └── policy-tests/
```

## 🚀 Features

### 1. RBAC Security Model
- **Admin Role**: Full administrative access with MFA requirement
- **Developer Role**: Development resources with limited production access
- **ReadOnly Role**: View-only access for auditing and monitoring
- **Custom Roles**: Template for organization-specific roles

### 2. Single Sign-On (SSO)
- AWS IAM Identity Center integration
- SAML 2.0 federation support
- External IdP connectivity (Okta, Azure AD, Ping Identity)
- Session management and timeout policies

### 3. Multi-Factor Authentication (MFA)
- Virtual MFA device support
- Hardware token integration
- SMS-based verification (backup)
- MFA enforcement policies

### 4. Token-Based Access
- AWS Cognito User Pools
- OAuth 2.0 / OpenID Connect
- JWT token validation
- Refresh token rotation

## 🛠️ Prerequisites

- AWS CLI v2.x configured
- Terraform >= 1.5.0
- Python >= 3.9
- AWS account with appropriate permissions

## 📦 Quick Start

```bash
# Clone and navigate
cd cloud-iam-secure-access

# Initialize Terraform
cd terraform/environments/dev
terraform init

# Plan deployment
terraform plan -var-file="terraform.tfvars"

# Apply configuration
terraform apply -var-file="terraform.tfvars"
```

## 🔐 Security Best Practices Implemented

1. **Least Privilege**: All policies follow minimum necessary permissions
2. **MFA Enforcement**: Required for all privileged operations
3. **Credential Rotation**: Automated key rotation every 90 days
4. **Session Policies**: Maximum session duration limits
5. **Audit Logging**: CloudTrail integration for all IAM activities
6. **Permission Boundaries**: Prevent privilege escalation

## 📊 Compliance Alignment

- SOC 2 Type II
- ISO 27001
- NIST 800-53
- CIS AWS Benchmark
- PCI-DSS

## 📝 License

MIT License - See LICENSE file for details

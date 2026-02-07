# SSO & MFA Setup Runbook

## Overview

This runbook provides step-by-step instructions for setting up Single Sign-On (SSO) and Multi-Factor Authentication (MFA) in the Cloud IAM Secure Access Architecture.

---

## Part 1: MFA Setup

### 1.1 Enable MFA for IAM Users (Console)

1. **Sign in to AWS Console** as an administrator
2. Navigate to **IAM > Users**
3. Select the user
4. Go to **Security credentials** tab
5. Under **Multi-factor authentication (MFA)**, click **Manage**
6. Select **Virtual MFA device**
7. Follow the wizard to scan QR code with authenticator app
8. Enter two consecutive codes to verify

### 1.2 Enable MFA Using Script

```bash
# List users without MFA
python scripts/setup-mfa.py --action list-no-mfa

# Create virtual MFA device for a user
python scripts/setup-mfa.py --action create-virtual-mfa --user johndoe

# Enable MFA with two consecutive codes
python scripts/setup-mfa.py --action enable-mfa \
    --user johndoe \
    --serial-number arn:aws:iam::123456789012:mfa/johndoe \
    --code1 123456 \
    --code2 789012
```

### 1.3 Enforce MFA via Policy

The Terraform deployment automatically creates MFA enforcement policies. To attach to users:

```hcl
# Add user to MFA-enforced group
resource "aws_iam_user_group_membership" "mfa_user" {
  user   = "johndoe"
  groups = [module.mfa.mfa_enforced_group_name]
}
```

### 1.4 Using CLI with MFA

```bash
# Get session token with MFA
aws sts get-session-token \
    --serial-number arn:aws:iam::123456789012:mfa/johndoe \
    --token-code 123456

# Export credentials
export AWS_ACCESS_KEY_ID=ASIAEXAMPLE
export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
export AWS_SESSION_TOKEN=FwoGZXIvYXdzEBYaDEQUj...

# Use AWS CLI with temporary credentials
aws s3 ls
```

---

## Part 2: AWS IAM Identity Center (SSO) Setup

### 2.1 Enable IAM Identity Center

1. Sign in to **AWS Organizations management account**
2. Navigate to **IAM Identity Center**
3. Click **Enable**
4. Note the **Instance ARN** and **Identity Store ID**

### 2.2 Configure Identity Source

#### Option A: Built-in Identity Store

1. In IAM Identity Center, go to **Settings**
2. Choose **Identity source: Identity Center directory**
3. Create users and groups directly

#### Option B: External Identity Provider (Okta)

1. Go to **Settings > Identity source**
2. Click **Change identity source**
3. Select **External identity provider**
4. Download the SAML metadata file
5. In Okta:
   - Create new SAML 2.0 application
   - Upload AWS metadata
   - Configure attribute mapping
6. Upload Okta metadata to AWS

### 2.3 Create Permission Sets

```hcl
# In terraform.tfvars
sso_permission_sets = {
  admin = {
    name             = "AdministratorAccess"
    description      = "Full administrative access"
    session_duration = "PT1H"
    managed_policies = ["arn:aws:iam::aws:policy/AdministratorAccess"]
    inline_policy    = ""
  }
  developer = {
    name             = "DeveloperAccess"
    description      = "Developer access for non-production"
    session_duration = "PT4H"
    managed_policies = ["arn:aws:iam::aws:policy/PowerUserAccess"]
    inline_policy    = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Deny"
        Action   = ["iam:*", "organizations:*"]
        Resource = "*"
      }]
    })
  }
}
```

### 2.4 Assign Users to Accounts

1. In IAM Identity Center, go to **AWS accounts**
2. Select the target account
3. Click **Assign users or groups**
4. Select users/groups and permission set
5. Click **Assign**

---

## Part 3: SAML Federation Setup

### 3.1 Create SAML Provider

```hcl
# In Terraform
saml_providers = {
  okta = {
    name              = "OktaSAML"
    metadata_document = file("${path.module}/saml/okta-metadata.xml")
    assume_role_policy = ""
  }
}
```

### 3.2 Configure Okta SAML Application

1. **In Okta Admin Console:**
   - Applications > Create App Integration
   - Select **SAML 2.0**
   - Enter app name: "AWS Console"

2. **SAML Settings:**
   ```
   Single sign-on URL: https://signin.aws.amazon.com/saml
   Audience URI: urn:amazon:webservices
   ```

3. **Attribute Statements:**
   | Name | Value |
   |------|-------|
   | https://aws.amazon.com/SAML/Attributes/Role | arn:aws:iam::ACCOUNT:role/ROLE_NAME,arn:aws:iam::ACCOUNT:saml-provider/PROVIDER_NAME |
   | https://aws.amazon.com/SAML/Attributes/RoleSessionName | user.email |
   | https://aws.amazon.com/SAML/Attributes/SessionDuration | 3600 |

4. **Download Metadata:**
   - Sign On tab > View SAML setup instructions
   - Download Identity Provider metadata

### 3.3 Configure Azure AD SAML

1. **In Azure Portal:**
   - Enterprise Applications > New application
   - Search "AWS Single Sign-on"
   - Configure SAML

2. **Basic SAML Configuration:**
   ```
   Identifier: urn:amazon:webservices
   Reply URL: https://signin.aws.amazon.com/saml
   ```

3. **User Attributes & Claims:**
   - Add new claim for Role
   - Configure RoleSessionName

4. **Download Federation Metadata XML**

---

## Part 4: Token-Based Authentication (Cognito)

### 4.1 Configure Application

```javascript
// React/JavaScript Application
import { Amplify } from 'aws-amplify';

Amplify.configure({
  Auth: {
    region: 'us-east-1',
    userPoolId: 'us-east-1_XXXXXXX',
    userPoolWebClientId: 'XXXXXXXXXXXXXXXXXXXXXXXXXX',
    oauth: {
      domain: 'your-domain.auth.us-east-1.amazoncognito.com',
      scope: ['email', 'openid', 'profile'],
      redirectSignIn: 'https://localhost:3000/callback',
      redirectSignOut: 'https://localhost:3000/logout',
      responseType: 'code'
    }
  }
});
```

### 4.2 OAuth 2.0 Endpoints

| Endpoint | URL |
|----------|-----|
| Authorization | `https://{domain}/oauth2/authorize` |
| Token | `https://{domain}/oauth2/token` |
| UserInfo | `https://{domain}/oauth2/userInfo` |
| Logout | `https://{domain}/logout` |
| JWKS | `https://cognito-idp.{region}.amazonaws.com/{userPoolId}/.well-known/jwks.json` |

### 4.3 Get Tokens (CLI)

```bash
# Authorization Code Flow
curl -X POST \
  'https://your-domain.auth.us-east-1.amazoncognito.com/oauth2/token' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=authorization_code' \
  -d 'client_id=YOUR_CLIENT_ID' \
  -d 'code=AUTHORIZATION_CODE' \
  -d 'redirect_uri=https://localhost:3000/callback'

# Client Credentials Flow (M2M)
curl -X POST \
  'https://your-domain.auth.us-east-1.amazoncognito.com/oauth2/token' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -H 'Authorization: Basic BASE64_CLIENT_ID_SECRET' \
  -d 'grant_type=client_credentials' \
  -d 'scope=https://api.your-domain.local/read'
```

### 4.4 Validate JWT Token

```python
import jwt
import requests

def validate_token(token, user_pool_id, region='us-east-1'):
    # Get JWKS
    jwks_url = f'https://cognito-idp.{region}.amazonaws.com/{user_pool_id}/.well-known/jwks.json'
    jwks = requests.get(jwks_url).json()
    
    # Get key
    headers = jwt.get_unverified_header(token)
    key = next(k for k in jwks['keys'] if k['kid'] == headers['kid'])
    
    # Verify token
    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(key)
    decoded = jwt.decode(
        token,
        public_key,
        algorithms=['RS256'],
        audience=client_id,
        issuer=f'https://cognito-idp.{region}.amazonaws.com/{user_pool_id}'
    )
    
    return decoded
```

---

## Part 5: Troubleshooting

### Common Issues

#### MFA Not Working

```bash
# Check MFA device status
aws iam list-mfa-devices --user-name johndoe

# Resync MFA device
aws iam resync-mfa-device \
    --user-name johndoe \
    --serial-number arn:aws:iam::123456789012:mfa/johndoe \
    --authentication-code1 123456 \
    --authentication-code2 789012
```

#### SSO Login Fails

1. Check SAML metadata is current
2. Verify attribute mappings
3. Check CloudTrail for authentication errors:
   ```bash
   aws cloudtrail lookup-events \
       --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin
   ```

#### Token Validation Errors

1. Check token expiration
2. Verify audience claim matches client ID
3. Ensure JWKS endpoint is accessible

### Audit Logging

```bash
# Check authentication events
python scripts/audit-access.py --action full-audit --output-file audit-report.json

# Check specific user
python scripts/audit-access.py --action user-permissions --user johndoe
```

---

## Part 6: Security Best Practices

### MFA

- ✅ Require MFA for all privileged users
- ✅ Use virtual MFA or hardware tokens (avoid SMS)
- ✅ Enforce MFA for console AND API access
- ✅ Set MFA session age limits

### SSO

- ✅ Use centralized identity provider
- ✅ Implement just-in-time provisioning
- ✅ Set appropriate session durations
- ✅ Require MFA at IdP level

### Tokens

- ✅ Use short-lived access tokens (< 1 hour)
- ✅ Implement token rotation
- ✅ Validate tokens on every request
- ✅ Use secure token storage (not localStorage)

### General

- ✅ Follow least privilege principle
- ✅ Use permission boundaries
- ✅ Enable CloudTrail logging
- ✅ Regular access reviews
- ✅ Automate credential rotation

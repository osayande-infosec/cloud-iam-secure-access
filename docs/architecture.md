# Cloud IAM Secure Access Architecture

## Overview

This document describes the architecture and design decisions for the Cloud IAM Secure Access system built on AWS infrastructure.

## Architecture Components

### 1. Identity Layer

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        IDENTITY LAYER                                    │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐         │
│  │  AWS Cognito    │  │  IAM Identity   │  │  SAML/OIDC      │         │
│  │  User Pools     │  │  Center (SSO)   │  │  Federation     │         │
│  │                 │  │                 │  │                 │         │
│  │ • User signup   │  │ • Centralized   │  │ • External IdP  │         │
│  │ • Authentication│  │   access        │  │   integration   │         │
│  │ • MFA           │  │ • Permission    │  │ • Okta/Azure AD │         │
│  │ • OAuth 2.0     │  │   sets          │  │ • SAML 2.0      │         │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘         │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

### 2. Authorization Layer (RBAC)

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     AUTHORIZATION LAYER (RBAC)                          │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  ┌─────────────────────────────────────────────────────────────┐       │
│  │                    PERMISSION BOUNDARY                       │       │
│  │   (Maximum permissions envelope - prevents escalation)       │       │
│  └─────────────────────────────────────────────────────────────┘       │
│                              │                                          │
│         ┌────────────────────┼────────────────────┐                    │
│         ▼                    ▼                    ▼                     │
│  ┌─────────────┐     ┌─────────────┐     ┌─────────────┐              │
│  │  ADMIN      │     │  DEVELOPER  │     │  READONLY   │              │
│  │  ROLE       │     │  ROLE       │     │  ROLE       │              │
│  │             │     │             │     │             │              │
│  │ Full access │     │ Dev/Staging │     │ View only   │              │
│  │ MFA required│     │ Limited prod│     │ Audit access│              │
│  │ 1hr session │     │ 4hr session │     │ 8hr session │              │
│  └─────────────┘     └─────────────┘     └─────────────┘              │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

### 3. Authentication Flow

```
┌──────────┐     ┌──────────┐     ┌──────────┐     ┌──────────┐
│  User    │────▶│ Cognito  │────▶│   MFA    │────▶│  Token   │
│  Login   │     │  Auth    │     │  Check   │     │  Issue   │
└──────────┘     └──────────┘     └──────────┘     └──────────┘
                      │                                  │
                      ▼                                  ▼
               ┌──────────┐                       ┌──────────┐
               │ Password │                       │  JWT     │
               │ Policy   │                       │  Tokens  │
               │ Check    │                       │          │
               └──────────┘                       │ • Access │
                                                  │ • ID     │
                                                  │ • Refresh│
                                                  └──────────┘
```

## Security Controls

### Multi-Factor Authentication (MFA)

| Role Type | MFA Requirement | Session Duration |
|-----------|-----------------|------------------|
| Admin     | Required        | 1 hour           |
| Developer | Required        | 4 hours          |
| ReadOnly  | Optional        | 8 hours          |
| Auditor   | Required        | 2 hours          |

### Password Policy

```json
{
  "minimum_length": 14,
  "require_lowercase": true,
  "require_uppercase": true,
  "require_numbers": true,
  "require_symbols": true,
  "password_history": 24,
  "max_age_days": 90
}
```

### Token Configuration

| Token Type    | Validity    | Rotation Policy |
|---------------|-------------|-----------------|
| Access Token  | 60 minutes  | On request      |
| ID Token      | 60 minutes  | On request      |
| Refresh Token | 30 days     | Sliding window  |

## Data Flow

### 1. User Authentication

```
User ─────────────────────────────────────────────────────────────▶ AWS
     │                                                               │
     │ 1. Login Request (username/password)                         │
     │────────────────────────────────────────▶ Cognito User Pool  │
     │                                                │              │
     │ 2. MFA Challenge                               │              │
     │◀───────────────────────────────────────────────┘              │
     │                                                               │
     │ 3. MFA Response (TOTP code)                                  │
     │────────────────────────────────────────▶ Cognito             │
     │                                                │              │
     │ 4. JWT Tokens (Access, ID, Refresh)            │              │
     │◀───────────────────────────────────────────────┘              │
```

### 2. Role Assumption

```
User ─────────────────────────────────────────────────────────────▶ AWS
     │                                                               │
     │ 1. AssumeRoleWithWebIdentity (JWT token)                     │
     │────────────────────────────────────────▶ STS                 │
     │                                                │              │
     │ 2. Validate Token                              │              │
     │                          Cognito ◀─────────────┘              │
     │                                                               │
     │ 3. Check MFA Condition                                       │
     │                          IAM Policy ──────────▶              │
     │                                                               │
     │ 4. Temporary Credentials                                     │
     │◀──────────────────────────────────────────────────────────────│
```

## Network Security

### VPC Endpoints

```
┌─────────────────────────────────────────────────────────────────────────┐
│                              VPC                                         │
│  ┌─────────────────────────────────────────────────────────────┐       │
│  │                     Private Subnet                           │       │
│  │                                                              │       │
│  │  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐   │       │
│  │  │   EC2    │  │  Lambda  │  │   ECS    │  │   RDS    │   │       │
│  │  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘   │       │
│  │       │              │              │              │        │       │
│  │       └──────────────┼──────────────┼──────────────┘        │       │
│  │                      │              │                       │       │
│  └──────────────────────┼──────────────┼───────────────────────┘       │
│                         │              │                                │
│  ┌──────────────────────┼──────────────┼───────────────────────┐       │
│  │              VPC Endpoints           │                       │       │
│  │  ┌───────────┐  ┌───────────┐  ┌───────────┐               │       │
│  │  │    STS    │  │  Cognito  │  │ CloudWatch│               │       │
│  │  │  Endpoint │  │  Endpoint │  │  Endpoint │               │       │
│  │  └───────────┘  └───────────┘  └───────────┘               │       │
│  └─────────────────────────────────────────────────────────────┘       │
└─────────────────────────────────────────────────────────────────────────┘
```

## Compliance Mapping

### SOC 2 Controls

| Control | Implementation |
|---------|---------------|
| CC6.1   | IAM policies with least privilege |
| CC6.2   | MFA enforcement for privileged access |
| CC6.3   | Role-based access control (RBAC) |
| CC6.6   | Session timeout policies |
| CC6.7   | CloudTrail audit logging |

### NIST 800-53 Controls

| Control | Implementation |
|---------|---------------|
| AC-2    | IAM user and role management |
| AC-3    | RBAC policies |
| AC-6    | Permission boundaries |
| IA-2    | MFA enforcement |
| AU-2    | CloudTrail logging |

## Monitoring & Alerting

### CloudWatch Alarms

1. **Failed Login Attempts**
   - Threshold: >5 failures in 5 minutes
   - Action: SNS notification

2. **Root Account Usage**
   - Threshold: Any activity
   - Action: SNS notification + Security Hub finding

3. **Unauthorized API Calls**
   - Threshold: Any AccessDenied errors
   - Action: CloudWatch Logs + alerting

### Security Hub Integration

- IAM best practice findings
- CIS AWS Benchmark compliance
- Automated remediation workflows

## Disaster Recovery

### Multi-Region Considerations

- Cognito User Pools are regional
- Consider replication strategy for user data
- IAM policies are global
- CloudTrail can be multi-region

### Recovery Time Objectives

| Component | RTO | RPO |
|-----------|-----|-----|
| IAM Roles | 0 | 0 |
| Cognito | 4h | 1h |
| Audit Logs | 0 | 0 |

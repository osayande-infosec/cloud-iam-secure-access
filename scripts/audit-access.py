#!/usr/bin/env python3
"""
IAM Access Audit Script
=======================
Generates comprehensive IAM access audit reports for compliance and security review.

Usage:
    python audit-access.py --action full-audit
    python audit-access.py --action user-permissions --user username
    python audit-access.py --action role-analysis
    python audit-access.py --action policy-analysis
    python audit-access.py --action unused-credentials
"""

import argparse
import json
import sys
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional
from collections import defaultdict

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("Error: boto3 is required. Install with: pip install boto3")
    sys.exit(1)


class IAMAuditManager:
    """Comprehensive IAM audit and analysis tool."""

    def __init__(self, profile: Optional[str] = None, region: str = 'us-east-1'):
        """Initialize the audit manager."""
        session_kwargs = {'region_name': region}
        if profile:
            session_kwargs['profile_name'] = profile
        
        self.session = boto3.Session(**session_kwargs)
        self.iam = self.session.client('iam')
        self.sts = self.session.client('sts')
        self.access_analyzer = self.session.client('accessanalyzer')

    def get_account_id(self) -> str:
        """Get the current AWS account ID."""
        return self.sts.get_caller_identity()['Account']

    def generate_full_audit_report(self) -> Dict:
        """Generate a comprehensive IAM audit report."""
        print("Generating full IAM audit report...")
        
        report = {
            'GeneratedAt': datetime.utcnow().isoformat(),
            'AccountId': self.get_account_id(),
            'AuditSections': {}
        }
        
        # User Analysis
        print("  Analyzing users...")
        report['AuditSections']['Users'] = self._audit_users()
        
        # Role Analysis
        print("  Analyzing roles...")
        report['AuditSections']['Roles'] = self._audit_roles()
        
        # Policy Analysis
        print("  Analyzing policies...")
        report['AuditSections']['Policies'] = self._audit_policies()
        
        # Group Analysis
        print("  Analyzing groups...")
        report['AuditSections']['Groups'] = self._audit_groups()
        
        # Security Findings
        print("  Generating security findings...")
        report['SecurityFindings'] = self._generate_security_findings(report['AuditSections'])
        
        # Compliance Summary
        report['ComplianceSummary'] = self._generate_compliance_summary(report)
        
        return report

    def _audit_users(self) -> Dict:
        """Audit all IAM users."""
        users = []
        paginator = self.iam.get_paginator('list_users')
        
        for page in paginator.paginate():
            for user in page['Users']:
                user_info = self._get_user_details(user['UserName'])
                users.append(user_info)
        
        # Calculate statistics
        users_with_mfa = sum(1 for u in users if u.get('MFAEnabled', False))
        users_with_password = sum(1 for u in users if u.get('HasPassword', False))
        users_with_keys = sum(1 for u in users if u.get('AccessKeyCount', 0) > 0)
        inactive_users = [u for u in users if u.get('InactiveDays', 0) > 90]
        
        return {
            'TotalUsers': len(users),
            'Statistics': {
                'UsersWithMFA': users_with_mfa,
                'UsersWithPassword': users_with_password,
                'UsersWithAccessKeys': users_with_keys,
                'InactiveUsers': len(inactive_users),
                'MFACompliancePercentage': round(users_with_mfa / len(users) * 100, 2) if users else 0
            },
            'InactiveUsers': [
                {'UserName': u['UserName'], 'InactiveDays': u.get('InactiveDays')}
                for u in inactive_users
            ],
            'UserDetails': users
        }

    def _get_user_details(self, username: str) -> Dict:
        """Get detailed information about a user."""
        try:
            user = self.iam.get_user(UserName=username)['User']
            
            # Get MFA devices
            mfa_devices = self.iam.list_mfa_devices(UserName=username)['MFADevices']
            
            # Get access keys
            access_keys = self.iam.list_access_keys(UserName=username)['AccessKeyMetadata']
            
            # Get login profile (console access)
            has_password = False
            password_last_used = None
            try:
                login_profile = self.iam.get_login_profile(UserName=username)
                has_password = True
                password_last_used = user.get('PasswordLastUsed')
            except ClientError:
                pass
            
            # Get attached policies
            attached_policies = self.iam.list_attached_user_policies(UserName=username)['AttachedPolicies']
            
            # Get inline policies
            inline_policies = self.iam.list_user_policies(UserName=username)['PolicyNames']
            
            # Get groups
            groups = self.iam.list_groups_for_user(UserName=username)['Groups']
            
            # Calculate inactivity
            last_activity = self._get_last_activity(username, access_keys, password_last_used)
            inactive_days = (datetime.now(timezone.utc) - last_activity).days if last_activity else 999
            
            return {
                'UserName': username,
                'UserId': user['UserId'],
                'Arn': user['Arn'],
                'CreateDate': user['CreateDate'].isoformat(),
                'MFAEnabled': len(mfa_devices) > 0,
                'MFADeviceCount': len(mfa_devices),
                'HasPassword': has_password,
                'PasswordLastUsed': password_last_used.isoformat() if password_last_used else None,
                'AccessKeyCount': len(access_keys),
                'ActiveAccessKeys': sum(1 for k in access_keys if k['Status'] == 'Active'),
                'AttachedPolicies': [p['PolicyName'] for p in attached_policies],
                'InlinePolicies': inline_policies,
                'Groups': [g['GroupName'] for g in groups],
                'LastActivity': last_activity.isoformat() if last_activity else 'Unknown',
                'InactiveDays': inactive_days
            }
        except ClientError as e:
            return {'UserName': username, 'Error': str(e)}

    def _get_last_activity(self, username: str, access_keys: List, password_last_used: datetime) -> Optional[datetime]:
        """Determine the last activity date for a user."""
        last_dates = []
        
        if password_last_used:
            last_dates.append(password_last_used)
        
        for key in access_keys:
            if key['Status'] == 'Active':
                try:
                    last_used = self.iam.get_access_key_last_used(AccessKeyId=key['AccessKeyId'])
                    if 'LastUsedDate' in last_used.get('AccessKeyLastUsed', {}):
                        last_dates.append(last_used['AccessKeyLastUsed']['LastUsedDate'])
                except ClientError:
                    pass
        
        return max(last_dates) if last_dates else None

    def _audit_roles(self) -> Dict:
        """Audit all IAM roles."""
        roles = []
        service_roles = []
        cross_account_roles = []
        
        paginator = self.iam.get_paginator('list_roles')
        
        for page in paginator.paginate():
            for role in page['Roles']:
                role_info = {
                    'RoleName': role['RoleName'],
                    'RoleId': role['RoleId'],
                    'Arn': role['Arn'],
                    'CreateDate': role['CreateDate'].isoformat(),
                    'Path': role['Path'],
                    'MaxSessionDuration': role.get('MaxSessionDuration', 3600)
                }
                
                # Analyze trust policy
                trust_policy = role.get('AssumeRolePolicyDocument', {})
                trust_analysis = self._analyze_trust_policy(trust_policy)
                role_info['TrustAnalysis'] = trust_analysis
                
                roles.append(role_info)
                
                if trust_analysis.get('IsServiceRole'):
                    service_roles.append(role['RoleName'])
                if trust_analysis.get('AllowsCrossAccount'):
                    cross_account_roles.append(role['RoleName'])
        
        return {
            'TotalRoles': len(roles),
            'Statistics': {
                'ServiceRoles': len(service_roles),
                'CrossAccountRoles': len(cross_account_roles),
                'UserAssumedRoles': len(roles) - len(service_roles)
            },
            'CrossAccountRoles': cross_account_roles,
            'RoleDetails': roles[:50]  # Limit to first 50 for readability
        }

    def _analyze_trust_policy(self, policy: Dict) -> Dict:
        """Analyze a role's trust policy for security concerns."""
        analysis = {
            'IsServiceRole': False,
            'AllowsCrossAccount': False,
            'AllowsWildcard': False,
            'TrustedEntities': [],
            'Concerns': []
        }
        
        if not policy:
            return analysis
        
        for statement in policy.get('Statement', []):
            if statement.get('Effect') != 'Allow':
                continue
            
            principal = statement.get('Principal', {})
            
            # Handle * principal
            if principal == '*' or principal.get('AWS') == '*':
                analysis['AllowsWildcard'] = True
                analysis['Concerns'].append('Allows any AWS principal to assume role')
            
            # Check for service principals
            service = principal.get('Service', [])
            if service:
                analysis['IsServiceRole'] = True
                if isinstance(service, str):
                    analysis['TrustedEntities'].append(f"Service: {service}")
                else:
                    analysis['TrustedEntities'].extend([f"Service: {s}" for s in service])
            
            # Check for cross-account access
            aws_principal = principal.get('AWS', [])
            if aws_principal:
                if isinstance(aws_principal, str):
                    aws_principal = [aws_principal]
                
                account_id = self.get_account_id()
                for p in aws_principal:
                    if p != '*' and account_id not in p:
                        analysis['AllowsCrossAccount'] = True
                        analysis['TrustedEntities'].append(f"AWS: {p}")
        
        return analysis

    def _audit_policies(self) -> Dict:
        """Audit all IAM policies."""
        policies = []
        admin_policies = []
        wildcard_policies = []
        
        paginator = self.iam.get_paginator('list_policies')
        
        for page in paginator.paginate(Scope='Local'):
            for policy in page['Policies']:
                policy_info = {
                    'PolicyName': policy['PolicyName'],
                    'PolicyId': policy['PolicyId'],
                    'Arn': policy['Arn'],
                    'CreateDate': policy['CreateDate'].isoformat(),
                    'AttachmentCount': policy['AttachmentCount'],
                    'DefaultVersionId': policy['DefaultVersionId']
                }
                
                # Get policy document
                try:
                    version = self.iam.get_policy_version(
                        PolicyArn=policy['Arn'],
                        VersionId=policy['DefaultVersionId']
                    )
                    policy_doc = version['PolicyVersion']['Document']
                    analysis = self._analyze_policy_document(policy_doc)
                    policy_info['Analysis'] = analysis
                    
                    if analysis.get('HasAdminAccess'):
                        admin_policies.append(policy['PolicyName'])
                    if analysis.get('HasWildcardActions'):
                        wildcard_policies.append(policy['PolicyName'])
                        
                except ClientError:
                    pass
                
                policies.append(policy_info)
        
        return {
            'TotalPolicies': len(policies),
            'Statistics': {
                'AttachedPolicies': sum(1 for p in policies if p['AttachmentCount'] > 0),
                'UnattachedPolicies': sum(1 for p in policies if p['AttachmentCount'] == 0),
                'AdminPolicies': len(admin_policies),
                'WildcardPolicies': len(wildcard_policies)
            },
            'AdminPolicies': admin_policies,
            'WildcardPolicies': wildcard_policies,
            'PolicyDetails': policies[:30]  # Limit for readability
        }

    def _analyze_policy_document(self, policy: Dict) -> Dict:
        """Analyze a policy document for security concerns."""
        analysis = {
            'HasAdminAccess': False,
            'HasWildcardActions': False,
            'HasWildcardResources': False,
            'Concerns': []
        }
        
        for statement in policy.get('Statement', []):
            if statement.get('Effect') != 'Allow':
                continue
            
            actions = statement.get('Action', [])
            if isinstance(actions, str):
                actions = [actions]
            
            resources = statement.get('Resource', [])
            if isinstance(resources, str):
                resources = [resources]
            
            # Check for admin access
            if '*' in actions and '*' in resources:
                analysis['HasAdminAccess'] = True
                analysis['Concerns'].append('Full administrative access (*:*)')
            
            # Check for wildcard actions
            for action in actions:
                if '*' in action:
                    analysis['HasWildcardActions'] = True
            
            # Check for wildcard resources
            if '*' in resources:
                analysis['HasWildcardResources'] = True
        
        return analysis

    def _audit_groups(self) -> Dict:
        """Audit all IAM groups."""
        groups = []
        paginator = self.iam.get_paginator('list_groups')
        
        for page in paginator.paginate():
            for group in page['Groups']:
                # Get group members
                members = self.iam.get_group(GroupName=group['GroupName'])['Users']
                
                # Get attached policies
                attached = self.iam.list_attached_group_policies(GroupName=group['GroupName'])['AttachedPolicies']
                
                # Get inline policies
                inline = self.iam.list_group_policies(GroupName=group['GroupName'])['PolicyNames']
                
                groups.append({
                    'GroupName': group['GroupName'],
                    'GroupId': group['GroupId'],
                    'Arn': group['Arn'],
                    'CreateDate': group['CreateDate'].isoformat(),
                    'MemberCount': len(members),
                    'Members': [m['UserName'] for m in members],
                    'AttachedPolicies': [p['PolicyName'] for p in attached],
                    'InlinePolicies': inline
                })
        
        empty_groups = [g['GroupName'] for g in groups if g['MemberCount'] == 0]
        
        return {
            'TotalGroups': len(groups),
            'Statistics': {
                'EmptyGroups': len(empty_groups),
                'GroupsWithInlinePolicies': sum(1 for g in groups if g['InlinePolicies'])
            },
            'EmptyGroups': empty_groups,
            'GroupDetails': groups
        }

    def _generate_security_findings(self, audit_sections: Dict) -> List[Dict]:
        """Generate security findings based on audit results."""
        findings = []
        
        # User-related findings
        users = audit_sections.get('Users', {})
        if users.get('Statistics', {}).get('MFACompliancePercentage', 100) < 100:
            findings.append({
                'Severity': 'HIGH',
                'Category': 'MFA',
                'Finding': 'Users without MFA enabled',
                'Detail': f"{users['Statistics']['UsersWithMFA']} of {users['TotalUsers']} users have MFA enabled",
                'Recommendation': 'Enable MFA for all users'
            })
        
        if users.get('InactiveUsers'):
            findings.append({
                'Severity': 'MEDIUM',
                'Category': 'Inactive Accounts',
                'Finding': 'Inactive user accounts detected',
                'Detail': f"{len(users['InactiveUsers'])} users inactive for >90 days",
                'Recommendation': 'Review and disable/delete inactive accounts'
            })
        
        # Role-related findings
        roles = audit_sections.get('Roles', {})
        if roles.get('CrossAccountRoles'):
            findings.append({
                'Severity': 'MEDIUM',
                'Category': 'Cross-Account Access',
                'Finding': 'Cross-account roles detected',
                'Detail': f"{len(roles['CrossAccountRoles'])} roles allow cross-account access",
                'Recommendation': 'Review and validate cross-account trust relationships'
            })
        
        # Policy-related findings
        policies = audit_sections.get('Policies', {})
        if policies.get('AdminPolicies'):
            findings.append({
                'Severity': 'HIGH',
                'Category': 'Excessive Permissions',
                'Finding': 'Policies with administrative access',
                'Detail': f"{len(policies['AdminPolicies'])} policies grant full admin access",
                'Recommendation': 'Review and scope down permissions following least privilege'
            })
        
        if policies.get('Statistics', {}).get('UnattachedPolicies', 0) > 0:
            findings.append({
                'Severity': 'LOW',
                'Category': 'Unused Resources',
                'Finding': 'Unattached policies',
                'Detail': f"{policies['Statistics']['UnattachedPolicies']} policies are not attached",
                'Recommendation': 'Clean up unused policies'
            })
        
        # Group-related findings
        groups = audit_sections.get('Groups', {})
        if groups.get('EmptyGroups'):
            findings.append({
                'Severity': 'LOW',
                'Category': 'Unused Resources',
                'Finding': 'Empty groups',
                'Detail': f"{len(groups['EmptyGroups'])} groups have no members",
                'Recommendation': 'Delete empty groups'
            })
        
        return findings

    def _generate_compliance_summary(self, report: Dict) -> Dict:
        """Generate compliance summary."""
        findings = report.get('SecurityFindings', [])
        
        high_findings = sum(1 for f in findings if f['Severity'] == 'HIGH')
        medium_findings = sum(1 for f in findings if f['Severity'] == 'MEDIUM')
        low_findings = sum(1 for f in findings if f['Severity'] == 'LOW')
        
        # Calculate compliance score (simple weighted calculation)
        total_possible = 100
        deductions = (high_findings * 15) + (medium_findings * 10) + (low_findings * 5)
        score = max(0, total_possible - deductions)
        
        return {
            'OverallScore': score,
            'FindingsSummary': {
                'High': high_findings,
                'Medium': medium_findings,
                'Low': low_findings,
                'Total': len(findings)
            },
            'ComplianceStatus': 'COMPLIANT' if high_findings == 0 else 'NON-COMPLIANT',
            'RecommendedActions': [f['Recommendation'] for f in findings if f['Severity'] == 'HIGH']
        }

    def get_user_permissions(self, username: str) -> Dict:
        """Get all effective permissions for a user."""
        permissions = {
            'UserName': username,
            'DirectPolicies': [],
            'GroupPolicies': [],
            'EffectivePermissions': []
        }
        
        # Direct user policies
        attached = self.iam.list_attached_user_policies(UserName=username)['AttachedPolicies']
        inline = self.iam.list_user_policies(UserName=username)['PolicyNames']
        
        permissions['DirectPolicies'] = {
            'Attached': [p['PolicyName'] for p in attached],
            'Inline': inline
        }
        
        # Group-inherited policies
        groups = self.iam.list_groups_for_user(UserName=username)['Groups']
        for group in groups:
            group_attached = self.iam.list_attached_group_policies(GroupName=group['GroupName'])['AttachedPolicies']
            group_inline = self.iam.list_group_policies(GroupName=group['GroupName'])['PolicyNames']
            
            permissions['GroupPolicies'].append({
                'GroupName': group['GroupName'],
                'Attached': [p['PolicyName'] for p in group_attached],
                'Inline': group_inline
            })
        
        return permissions


def main():
    parser = argparse.ArgumentParser(description='IAM Access Audit Tool')
    parser.add_argument('--action', required=True,
                       choices=['full-audit', 'user-permissions', 'role-analysis',
                               'policy-analysis', 'unused-credentials'],
                       help='Action to perform')
    parser.add_argument('--user', help='Username for user-specific actions')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--region', default='us-east-1', help='AWS region')
    parser.add_argument('--output-file', help='Write output to file')
    
    args = parser.parse_args()
    
    manager = IAMAuditManager(profile=args.profile, region=args.region)
    
    result = None
    
    if args.action == 'full-audit':
        result = manager.generate_full_audit_report()
        
    elif args.action == 'user-permissions':
        if not args.user:
            print("Error: --user is required for user-permissions action")
            sys.exit(1)
        result = manager.get_user_permissions(args.user)
        
    elif args.action == 'role-analysis':
        result = manager._audit_roles()
        
    elif args.action == 'policy-analysis':
        result = manager._audit_policies()
        
    elif args.action == 'unused-credentials':
        users_audit = manager._audit_users()
        result = {
            'InactiveUsers': users_audit.get('InactiveUsers', []),
            'TotalInactive': len(users_audit.get('InactiveUsers', []))
        }
    
    # Output result
    output = json.dumps(result, indent=2, default=str)
    
    if args.output_file:
        with open(args.output_file, 'w') as f:
            f.write(output)
        print(f"Report written to {args.output_file}")
    else:
        print(output)


if __name__ == '__main__':
    main()

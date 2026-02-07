#!/usr/bin/env python3
"""
IAM Credential Rotation Script
==============================
Automates rotation of IAM access keys and monitors credential age.

Usage:
    python rotate-credentials.py --action check-age
    python rotate-credentials.py --action rotate-key --user username
    python rotate-credentials.py --action list-old-keys --days 90
    python rotate-credentials.py --action generate-report
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("Error: boto3 is required. Install with: pip install boto3")
    sys.exit(1)


class CredentialRotationManager:
    """Manages IAM credential rotation and age monitoring."""

    def __init__(self, profile: Optional[str] = None, region: str = 'us-east-1'):
        """Initialize the credential rotation manager."""
        session_kwargs = {'region_name': region}
        if profile:
            session_kwargs['profile_name'] = profile
        
        self.session = boto3.Session(**session_kwargs)
        self.iam = self.session.client('iam')
        self.sts = self.session.client('sts')
        
        # Default rotation policy (in days)
        self.max_key_age = 90
        self.warning_age = 75

    def get_account_id(self) -> str:
        """Get the current AWS account ID."""
        return self.sts.get_caller_identity()['Account']

    def list_all_access_keys(self) -> List[Dict]:
        """List all access keys for all users with age information."""
        all_keys = []
        paginator = self.iam.get_paginator('list_users')
        
        for page in paginator.paginate():
            for user in page['Users']:
                username = user['UserName']
                try:
                    keys_response = self.iam.list_access_keys(UserName=username)
                    for key in keys_response['AccessKeyMetadata']:
                        key_age = self._calculate_key_age(key['CreateDate'])
                        last_used = self._get_key_last_used(key['AccessKeyId'])
                        
                        all_keys.append({
                            'UserName': username,
                            'AccessKeyId': key['AccessKeyId'],
                            'Status': key['Status'],
                            'CreateDate': key['CreateDate'].isoformat(),
                            'AgeDays': key_age,
                            'LastUsed': last_used,
                            'NeedsRotation': key_age > self.max_key_age,
                            'Warning': key_age > self.warning_age
                        })
                except ClientError as e:
                    print(f"Warning: Could not get keys for {username}: {e}")
        
        return all_keys

    def _calculate_key_age(self, create_date: datetime) -> int:
        """Calculate the age of an access key in days."""
        now = datetime.now(timezone.utc)
        age = now - create_date
        return age.days

    def _get_key_last_used(self, access_key_id: str) -> Dict:
        """Get the last used information for an access key."""
        try:
            response = self.iam.get_access_key_last_used(AccessKeyId=access_key_id)
            last_used = response.get('AccessKeyLastUsed', {})
            
            if 'LastUsedDate' in last_used:
                return {
                    'LastUsedDate': last_used['LastUsedDate'].isoformat(),
                    'ServiceName': last_used.get('ServiceName', 'Unknown'),
                    'Region': last_used.get('Region', 'Unknown')
                }
            return {'LastUsedDate': 'Never', 'ServiceName': 'N/A', 'Region': 'N/A'}
        except ClientError:
            return {'LastUsedDate': 'Unknown', 'ServiceName': 'Unknown', 'Region': 'Unknown'}

    def list_old_keys(self, days: int = 90) -> List[Dict]:
        """List all access keys older than specified days."""
        all_keys = self.list_all_access_keys()
        return [key for key in all_keys if key['AgeDays'] > days]

    def check_key_age(self, username: str) -> List[Dict]:
        """Check access key ages for a specific user."""
        try:
            keys_response = self.iam.list_access_keys(UserName=username)
            user_keys = []
            
            for key in keys_response['AccessKeyMetadata']:
                key_age = self._calculate_key_age(key['CreateDate'])
                last_used = self._get_key_last_used(key['AccessKeyId'])
                
                status = 'OK'
                if key_age > self.max_key_age:
                    status = 'ROTATE_REQUIRED'
                elif key_age > self.warning_age:
                    status = 'WARNING'
                
                user_keys.append({
                    'AccessKeyId': key['AccessKeyId'],
                    'Status': key['Status'],
                    'CreateDate': key['CreateDate'].isoformat(),
                    'AgeDays': key_age,
                    'RotationStatus': status,
                    'LastUsed': last_used
                })
            
            return user_keys
            
        except ClientError as e:
            return [{'Error': str(e)}]

    def rotate_access_key(self, username: str, old_key_id: Optional[str] = None) -> Dict:
        """Rotate access key for a user."""
        try:
            # Get existing keys
            existing_keys = self.iam.list_access_keys(UserName=username)['AccessKeyMetadata']
            
            if len(existing_keys) >= 2 and not old_key_id:
                return {
                    'Success': False,
                    'Error': 'User has 2 access keys. Specify --old-key-id to delete one.',
                    'ExistingKeys': [k['AccessKeyId'] for k in existing_keys]
                }
            
            # Create new access key
            new_key = self.iam.create_access_key(UserName=username)['AccessKey']
            
            result = {
                'Success': True,
                'UserName': username,
                'NewAccessKey': {
                    'AccessKeyId': new_key['AccessKeyId'],
                    'SecretAccessKey': new_key['SecretAccessKey'],
                    'CreateDate': new_key['CreateDate'].isoformat()
                },
                'Warning': 'SAVE THE SECRET ACCESS KEY NOW! It will not be shown again.'
            }
            
            # Deactivate old key if specified
            if old_key_id:
                self.iam.update_access_key(
                    UserName=username,
                    AccessKeyId=old_key_id,
                    Status='Inactive'
                )
                result['DeactivatedKey'] = old_key_id
                result['Note'] = f'Old key {old_key_id} has been deactivated. Delete it after verifying the new key works.'
            
            return result
            
        except ClientError as e:
            return {'Success': False, 'Error': str(e)}

    def delete_access_key(self, username: str, access_key_id: str) -> Dict:
        """Delete an access key."""
        try:
            self.iam.delete_access_key(
                UserName=username,
                AccessKeyId=access_key_id
            )
            return {
                'Success': True,
                'Message': f'Access key {access_key_id} deleted for user {username}'
            }
        except ClientError as e:
            return {'Success': False, 'Error': str(e)}

    def deactivate_access_key(self, username: str, access_key_id: str) -> Dict:
        """Deactivate an access key."""
        try:
            self.iam.update_access_key(
                UserName=username,
                AccessKeyId=access_key_id,
                Status='Inactive'
            )
            return {
                'Success': True,
                'Message': f'Access key {access_key_id} deactivated for user {username}'
            }
        except ClientError as e:
            return {'Success': False, 'Error': str(e)}

    def generate_rotation_report(self) -> Dict:
        """Generate a comprehensive credential rotation report."""
        all_keys = self.list_all_access_keys()
        
        # Categorize keys
        active_keys = [k for k in all_keys if k['Status'] == 'Active']
        inactive_keys = [k for k in all_keys if k['Status'] == 'Inactive']
        needs_rotation = [k for k in all_keys if k['NeedsRotation'] and k['Status'] == 'Active']
        warning_keys = [k for k in all_keys if k['Warning'] and not k['NeedsRotation'] and k['Status'] == 'Active']
        never_used = [k for k in all_keys if k['LastUsed'].get('LastUsedDate') == 'Never' and k['Status'] == 'Active']
        
        report = {
            'GeneratedAt': datetime.utcnow().isoformat(),
            'AccountId': self.get_account_id(),
            'RotationPolicy': {
                'MaxKeyAgeDays': self.max_key_age,
                'WarningAgeDays': self.warning_age
            },
            'Summary': {
                'TotalKeys': len(all_keys),
                'ActiveKeys': len(active_keys),
                'InactiveKeys': len(inactive_keys),
                'KeysNeedingRotation': len(needs_rotation),
                'KeysWithWarning': len(warning_keys),
                'NeverUsedKeys': len(never_used),
                'CompliancePercentage': round(
                    (len(active_keys) - len(needs_rotation)) / len(active_keys) * 100, 2
                ) if active_keys else 100
            },
            'KeysNeedingRotation': [
                {
                    'UserName': k['UserName'],
                    'AccessKeyId': k['AccessKeyId'],
                    'AgeDays': k['AgeDays'],
                    'LastUsed': k['LastUsed'].get('LastUsedDate')
                }
                for k in needs_rotation
            ],
            'KeysWithWarning': [
                {
                    'UserName': k['UserName'],
                    'AccessKeyId': k['AccessKeyId'],
                    'AgeDays': k['AgeDays'],
                    'DaysUntilRotation': self.max_key_age - k['AgeDays']
                }
                for k in warning_keys
            ],
            'NeverUsedKeys': [
                {
                    'UserName': k['UserName'],
                    'AccessKeyId': k['AccessKeyId'],
                    'AgeDays': k['AgeDays'],
                    'Recommendation': 'Consider deleting if not needed'
                }
                for k in never_used
            ],
            'Recommendations': []
        }
        
        # Add recommendations
        if needs_rotation:
            report['Recommendations'].append(
                f"Immediately rotate {len(needs_rotation)} access key(s) that exceed the {self.max_key_age}-day limit."
            )
        
        if warning_keys:
            report['Recommendations'].append(
                f"Plan rotation for {len(warning_keys)} access key(s) approaching the rotation deadline."
            )
        
        if never_used:
            report['Recommendations'].append(
                f"Review {len(never_used)} never-used access key(s) for potential deletion."
            )
        
        if inactive_keys:
            report['Recommendations'].append(
                f"Consider deleting {len(inactive_keys)} inactive access key(s)."
            )
        
        return report


def main():
    parser = argparse.ArgumentParser(description='IAM Credential Rotation Tool')
    parser.add_argument('--action', required=True,
                       choices=['check-age', 'list-all', 'list-old-keys', 'rotate-key',
                               'delete-key', 'deactivate-key', 'generate-report'],
                       help='Action to perform')
    parser.add_argument('--user', help='Username for user-specific actions')
    parser.add_argument('--key-id', help='Access key ID')
    parser.add_argument('--old-key-id', help='Old access key ID to deactivate during rotation')
    parser.add_argument('--days', type=int, default=90, help='Age threshold in days')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--region', default='us-east-1', help='AWS region')
    parser.add_argument('--output', choices=['json', 'text'], default='text',
                       help='Output format')
    
    args = parser.parse_args()
    
    manager = CredentialRotationManager(profile=args.profile, region=args.region)
    
    result = None
    
    if args.action == 'check-age':
        if not args.user:
            print("Error: --user is required for check-age action")
            sys.exit(1)
        result = manager.check_key_age(args.user)
        
    elif args.action == 'list-all':
        result = manager.list_all_access_keys()
        
    elif args.action == 'list-old-keys':
        result = manager.list_old_keys(args.days)
        
    elif args.action == 'rotate-key':
        if not args.user:
            print("Error: --user is required for rotate-key action")
            sys.exit(1)
        result = manager.rotate_access_key(args.user, args.old_key_id)
        
    elif args.action == 'delete-key':
        if not args.user or not args.key_id:
            print("Error: --user and --key-id are required for delete-key action")
            sys.exit(1)
        result = manager.delete_access_key(args.user, args.key_id)
        
    elif args.action == 'deactivate-key':
        if not args.user or not args.key_id:
            print("Error: --user and --key-id are required for deactivate-key action")
            sys.exit(1)
        result = manager.deactivate_access_key(args.user, args.key_id)
        
    elif args.action == 'generate-report':
        result = manager.generate_rotation_report()
    
    # Output result
    print(json.dumps(result, indent=2, default=str))


if __name__ == '__main__':
    main()

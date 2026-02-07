#!/usr/bin/env python3
"""
MFA Setup and Management Script
================================
Automates MFA device enrollment and management for IAM users.

Usage:
    python setup-mfa.py --action list-users
    python setup-mfa.py --action check-mfa --user username
    python setup-mfa.py --action create-virtual-mfa --user username
    python setup-mfa.py --action enable-mfa --user username --serial-number arn:... --code1 123456 --code2 654321
"""

import argparse
import json
import sys
from datetime import datetime
from typing import Dict, List, Optional

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("Error: boto3 is required. Install with: pip install boto3")
    sys.exit(1)


class MFAManager:
    """Manages MFA device enrollment and status for IAM users."""

    def __init__(self, profile: Optional[str] = None, region: str = 'us-east-1'):
        """Initialize the MFA manager with AWS credentials."""
        session_kwargs = {'region_name': region}
        if profile:
            session_kwargs['profile_name'] = profile
        
        self.session = boto3.Session(**session_kwargs)
        self.iam = self.session.client('iam')
        self.sts = self.session.client('sts')

    def get_account_id(self) -> str:
        """Get the current AWS account ID."""
        return self.sts.get_caller_identity()['Account']

    def list_users(self) -> List[Dict]:
        """List all IAM users with their MFA status."""
        users = []
        paginator = self.iam.get_paginator('list_users')
        
        for page in paginator.paginate():
            for user in page['Users']:
                user_info = {
                    'UserName': user['UserName'],
                    'UserId': user['UserId'],
                    'Arn': user['Arn'],
                    'CreateDate': user['CreateDate'].isoformat(),
                    'PasswordLastUsed': user.get('PasswordLastUsed', 'Never').isoformat() if isinstance(user.get('PasswordLastUsed'), datetime) else 'Never',
                    'MFADevices': self._get_user_mfa_devices(user['UserName'])
                }
                users.append(user_info)
        
        return users

    def _get_user_mfa_devices(self, username: str) -> List[Dict]:
        """Get MFA devices for a specific user."""
        try:
            response = self.iam.list_mfa_devices(UserName=username)
            return [
                {
                    'SerialNumber': device['SerialNumber'],
                    'EnableDate': device['EnableDate'].isoformat()
                }
                for device in response['MFADevices']
            ]
        except ClientError as e:
            print(f"Warning: Could not get MFA devices for {username}: {e}")
            return []

    def check_user_mfa_status(self, username: str) -> Dict:
        """Check MFA status for a specific user."""
        try:
            # Get user info
            user_response = self.iam.get_user(UserName=username)
            user = user_response['User']
            
            # Get MFA devices
            mfa_response = self.iam.list_mfa_devices(UserName=username)
            mfa_devices = mfa_response['MFADevices']
            
            # Get virtual MFA devices
            virtual_mfa = self.iam.list_virtual_mfa_devices()
            user_virtual_mfa = [
                device for device in virtual_mfa['VirtualMFADevices']
                if device.get('User', {}).get('UserName') == username
            ]
            
            status = {
                'UserName': username,
                'UserArn': user['Arn'],
                'MFAEnabled': len(mfa_devices) > 0,
                'MFADeviceCount': len(mfa_devices),
                'Devices': [
                    {
                        'SerialNumber': d['SerialNumber'],
                        'EnableDate': d['EnableDate'].isoformat(),
                        'Type': 'Virtual' if 'mfa/' in d['SerialNumber'] else 'Hardware'
                    }
                    for d in mfa_devices
                ],
                'VirtualMFADevices': [
                    {
                        'SerialNumber': d['SerialNumber'],
                        'Status': 'Assigned' if d.get('User') else 'Unassigned'
                    }
                    for d in user_virtual_mfa
                ]
            }
            
            return status
            
        except ClientError as e:
            return {'Error': str(e), 'UserName': username}

    def create_virtual_mfa_device(self, username: str) -> Dict:
        """Create a virtual MFA device for a user."""
        try:
            account_id = self.get_account_id()
            device_name = username
            
            response = self.iam.create_virtual_mfa_device(
                VirtualMFADeviceName=device_name,
                Tags=[
                    {'Key': 'User', 'Value': username},
                    {'Key': 'CreatedBy', 'Value': 'MFAManager'},
                    {'Key': 'CreatedDate', 'Value': datetime.utcnow().isoformat()}
                ]
            )
            
            virtual_mfa = response['VirtualMFADevice']
            
            # Get QR code seed (base32)
            qr_code_seed = virtual_mfa['Base32StringSeed'].decode('utf-8')
            
            return {
                'Success': True,
                'SerialNumber': virtual_mfa['SerialNumber'],
                'QRCodeSeed': qr_code_seed,
                'Instructions': f"""
Virtual MFA Device Created Successfully!
=========================================

Serial Number: {virtual_mfa['SerialNumber']}

To set up your authenticator app:
1. Open your authenticator app (Google Authenticator, Authy, etc.)
2. Add a new account
3. Choose "Enter setup key manually"
4. Enter the following:
   - Account name: AWS-{account_id}-{username}
   - Key: {qr_code_seed}
   - Type: Time-based (TOTP)

After setup, enable MFA with:
python setup-mfa.py --action enable-mfa --user {username} \\
    --serial-number {virtual_mfa['SerialNumber']} \\
    --code1 <first_code> --code2 <second_code>

Note: code1 and code2 must be two consecutive codes from your authenticator.
"""
            }
            
        except ClientError as e:
            return {'Success': False, 'Error': str(e)}

    def enable_mfa_device(self, username: str, serial_number: str, 
                          auth_code_1: str, auth_code_2: str) -> Dict:
        """Enable an MFA device for a user."""
        try:
            self.iam.enable_mfa_device(
                UserName=username,
                SerialNumber=serial_number,
                AuthenticationCode1=auth_code_1,
                AuthenticationCode2=auth_code_2
            )
            
            return {
                'Success': True,
                'Message': f'MFA device {serial_number} enabled for user {username}',
                'UserName': username,
                'SerialNumber': serial_number
            }
            
        except ClientError as e:
            return {
                'Success': False,
                'Error': str(e),
                'UserName': username,
                'SerialNumber': serial_number
            }

    def deactivate_mfa_device(self, username: str, serial_number: str) -> Dict:
        """Deactivate an MFA device for a user."""
        try:
            self.iam.deactivate_mfa_device(
                UserName=username,
                SerialNumber=serial_number
            )
            
            return {
                'Success': True,
                'Message': f'MFA device {serial_number} deactivated for user {username}'
            }
            
        except ClientError as e:
            return {'Success': False, 'Error': str(e)}

    def delete_virtual_mfa_device(self, serial_number: str) -> Dict:
        """Delete a virtual MFA device."""
        try:
            self.iam.delete_virtual_mfa_device(SerialNumber=serial_number)
            return {
                'Success': True,
                'Message': f'Virtual MFA device {serial_number} deleted'
            }
        except ClientError as e:
            return {'Success': False, 'Error': str(e)}

    def list_users_without_mfa(self) -> List[Dict]:
        """List all users without MFA enabled."""
        all_users = self.list_users()
        return [user for user in all_users if len(user['MFADevices']) == 0]

    def generate_compliance_report(self) -> Dict:
        """Generate an MFA compliance report."""
        users = self.list_users()
        
        users_with_mfa = [u for u in users if len(u['MFADevices']) > 0]
        users_without_mfa = [u for u in users if len(u['MFADevices']) == 0]
        
        report = {
            'GeneratedAt': datetime.utcnow().isoformat(),
            'AccountId': self.get_account_id(),
            'Summary': {
                'TotalUsers': len(users),
                'UsersWithMFA': len(users_with_mfa),
                'UsersWithoutMFA': len(users_without_mfa),
                'CompliancePercentage': round(len(users_with_mfa) / len(users) * 100, 2) if users else 0
            },
            'UsersWithoutMFA': [
                {'UserName': u['UserName'], 'CreateDate': u['CreateDate']}
                for u in users_without_mfa
            ],
            'Recommendations': []
        }
        
        if users_without_mfa:
            report['Recommendations'].append(
                f"Enable MFA for {len(users_without_mfa)} user(s) to meet security compliance requirements."
            )
        
        if report['Summary']['CompliancePercentage'] < 100:
            report['Recommendations'].append(
                "Consider implementing an MFA enforcement policy to require MFA for all users."
            )
        
        return report


def main():
    parser = argparse.ArgumentParser(description='MFA Setup and Management Tool')
    parser.add_argument('--action', required=True, 
                       choices=['list-users', 'check-mfa', 'create-virtual-mfa', 
                               'enable-mfa', 'deactivate-mfa', 'delete-mfa',
                               'list-no-mfa', 'compliance-report'],
                       help='Action to perform')
    parser.add_argument('--user', help='Username for user-specific actions')
    parser.add_argument('--serial-number', help='MFA device serial number')
    parser.add_argument('--code1', help='First MFA code')
    parser.add_argument('--code2', help='Second MFA code')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--region', default='us-east-1', help='AWS region')
    parser.add_argument('--output', choices=['json', 'text'], default='text',
                       help='Output format')
    
    args = parser.parse_args()
    
    manager = MFAManager(profile=args.profile, region=args.region)
    
    result = None
    
    if args.action == 'list-users':
        result = manager.list_users()
        
    elif args.action == 'check-mfa':
        if not args.user:
            print("Error: --user is required for check-mfa action")
            sys.exit(1)
        result = manager.check_user_mfa_status(args.user)
        
    elif args.action == 'create-virtual-mfa':
        if not args.user:
            print("Error: --user is required for create-virtual-mfa action")
            sys.exit(1)
        result = manager.create_virtual_mfa_device(args.user)
        
    elif args.action == 'enable-mfa':
        if not all([args.user, args.serial_number, args.code1, args.code2]):
            print("Error: --user, --serial-number, --code1, and --code2 are required for enable-mfa action")
            sys.exit(1)
        result = manager.enable_mfa_device(args.user, args.serial_number, args.code1, args.code2)
        
    elif args.action == 'deactivate-mfa':
        if not all([args.user, args.serial_number]):
            print("Error: --user and --serial-number are required for deactivate-mfa action")
            sys.exit(1)
        result = manager.deactivate_mfa_device(args.user, args.serial_number)
        
    elif args.action == 'delete-mfa':
        if not args.serial_number:
            print("Error: --serial-number is required for delete-mfa action")
            sys.exit(1)
        result = manager.delete_virtual_mfa_device(args.serial_number)
        
    elif args.action == 'list-no-mfa':
        result = manager.list_users_without_mfa()
        
    elif args.action == 'compliance-report':
        result = manager.generate_compliance_report()
    
    # Output result
    if args.output == 'json':
        print(json.dumps(result, indent=2, default=str))
    else:
        if isinstance(result, dict) and 'Instructions' in result:
            print(result['Instructions'])
        else:
            print(json.dumps(result, indent=2, default=str))


if __name__ == '__main__':
    main()

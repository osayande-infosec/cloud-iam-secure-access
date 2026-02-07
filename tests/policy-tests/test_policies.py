"""
IAM Policy Tests
================
Unit tests for validating IAM policies follow security best practices.
"""

import json
import pytest
from pathlib import Path

# Policy file paths
POLICIES_DIR = Path(__file__).parent.parent / "policies" / "rbac"


class TestAdminPolicy:
    """Tests for the admin policy."""
    
    @pytest.fixture
    def policy(self):
        with open(POLICIES_DIR / "admin-policy.json") as f:
            return json.load(f)
    
    def test_policy_version(self, policy):
        """Policy should use the latest version."""
        assert policy["Version"] == "2012-10-17"
    
    def test_mfa_required(self, policy):
        """Admin access should require MFA."""
        mfa_conditions = []
        for statement in policy["Statement"]:
            if statement.get("Effect") == "Allow":
                condition = statement.get("Condition", {})
                if "aws:MultiFactorAuthPresent" in str(condition):
                    mfa_conditions.append(statement)
        
        assert len(mfa_conditions) > 0, "MFA should be required for admin access"
    
    def test_mfa_age_limit(self, policy):
        """Admin access should have MFA age limits."""
        for statement in policy["Statement"]:
            condition = statement.get("Condition", {})
            if "NumericLessThan" in condition:
                assert "aws:MultiFactorAuthAge" in condition["NumericLessThan"]
                age_limit = int(condition["NumericLessThan"]["aws:MultiFactorAuthAge"])
                assert age_limit <= 3600, "MFA age should be limited to 1 hour for admin"
    
    def test_audit_protection(self, policy):
        """Critical audit services should be protected."""
        protected_actions = [
            "cloudtrail:DeleteTrail",
            "cloudtrail:StopLogging",
            "config:DeleteConfigurationRecorder",
            "config:StopConfigurationRecorder"
        ]
        
        deny_statements = [s for s in policy["Statement"] if s.get("Effect") == "Deny"]
        denied_actions = []
        for statement in deny_statements:
            denied_actions.extend(statement.get("Action", []))
        
        for action in protected_actions:
            assert action in denied_actions, f"{action} should be denied"


class TestDeveloperPolicy:
    """Tests for the developer policy."""
    
    @pytest.fixture
    def policy(self):
        with open(POLICIES_DIR / "developer-policy.json") as f:
            return json.load(f)
    
    def test_policy_version(self, policy):
        """Policy should use the latest version."""
        assert policy["Version"] == "2012-10-17"
    
    def test_environment_restrictions(self, policy):
        """Developer access should be limited to dev/staging environments."""
        allow_statements = [s for s in policy["Statement"] if s.get("Effect") == "Allow"]
        
        # Check that environment-specific resources have conditions
        for statement in allow_statements:
            condition = statement.get("Condition", {})
            resource = statement.get("Resource", "")
            
            # If accessing EC2 instances, should have environment condition
            if any("ec2:" in a and "Describe" not in a for a in statement.get("Action", [])):
                if "*" in str(resource):
                    string_equals = condition.get("StringEquals", {})
                    if "ec2:ResourceTag/Environment" in string_equals:
                        envs = string_equals["ec2:ResourceTag/Environment"]
                        assert "production" not in envs, "Production should not be in allowed environments"
    
    def test_production_denied(self, policy):
        """Critical production actions should be denied."""
        deny_statements = [s for s in policy["Statement"] if s.get("Effect") == "Deny"]
        
        production_protected = False
        for statement in deny_statements:
            condition = statement.get("Condition", {})
            string_equals = condition.get("StringEquals", {})
            if string_equals.get("aws:ResourceTag/Environment") == "production":
                production_protected = True
                break
        
        assert production_protected, "Production environment should have explicit denies"
    
    def test_iam_denied(self, policy):
        """IAM modification should be denied for developers."""
        deny_statements = [s for s in policy["Statement"] if s.get("Effect") == "Deny"]
        
        iam_denied = False
        for statement in deny_statements:
            actions = statement.get("Action", [])
            if any("iam:" in a for a in actions):
                iam_denied = True
                break
        
        assert iam_denied, "IAM modification should be denied for developers"
    
    def test_security_services_denied(self, policy):
        """Security service modification should be denied."""
        security_services = ["cloudtrail", "config", "guardduty", "securityhub", "kms"]
        
        deny_statements = [s for s in policy["Statement"] if s.get("Effect") == "Deny"]
        denied_services = set()
        
        for statement in deny_statements:
            for action in statement.get("Action", []):
                for service in security_services:
                    if service in action.lower():
                        denied_services.add(service)
        
        for service in security_services:
            assert service in denied_services, f"{service} modification should be denied"
    
    def test_no_wildcard_allow_all(self, policy):
        """Policy should not have wildcard allow all without conditions."""
        allow_statements = [s for s in policy["Statement"] if s.get("Effect") == "Allow"]
        
        for statement in allow_statements:
            actions = statement.get("Action", [])
            resources = statement.get("Resource", [])
            condition = statement.get("Condition", {})
            
            # Check for *:* without conditions
            if actions == "*" and resources == "*":
                assert condition, "Wildcard allow (*:*) should have conditions"


class TestPolicyStructure:
    """General policy structure tests."""
    
    def test_all_policies_valid_json(self):
        """All policy files should be valid JSON."""
        for policy_file in POLICIES_DIR.glob("*.json"):
            with open(policy_file) as f:
                try:
                    json.load(f)
                except json.JSONDecodeError as e:
                    pytest.fail(f"Invalid JSON in {policy_file}: {e}")
    
    def test_all_policies_have_version(self):
        """All policies should have a Version statement."""
        for policy_file in POLICIES_DIR.glob("*.json"):
            with open(policy_file) as f:
                policy = json.load(f)
                assert "Version" in policy, f"Missing Version in {policy_file}"
    
    def test_all_policies_have_statements(self):
        """All policies should have Statement array."""
        for policy_file in POLICIES_DIR.glob("*.json"):
            with open(policy_file) as f:
                policy = json.load(f)
                assert "Statement" in policy, f"Missing Statement in {policy_file}"
                assert isinstance(policy["Statement"], list), f"Statement should be array in {policy_file}"
    
    def test_statements_have_required_fields(self):
        """All statements should have Effect, Action, and Resource."""
        for policy_file in POLICIES_DIR.glob("*.json"):
            with open(policy_file) as f:
                policy = json.load(f)
                for i, statement in enumerate(policy.get("Statement", [])):
                    assert "Effect" in statement, f"Missing Effect in statement {i} of {policy_file}"
                    has_action = "Action" in statement or "NotAction" in statement
                    has_resource = "Resource" in statement or "NotResource" in statement
                    assert has_action, f"Missing Action/NotAction in statement {i} of {policy_file}"
                    assert has_resource, f"Missing Resource/NotResource in statement {i} of {policy_file}"


def test_least_privilege_principle():
    """Verify policies follow least privilege principle."""
    issues = []
    
    for policy_file in POLICIES_DIR.glob("*.json"):
        with open(policy_file) as f:
            policy = json.load(f)
        
        for statement in policy.get("Statement", []):
            if statement.get("Effect") != "Allow":
                continue
            
            actions = statement.get("Action", [])
            resources = statement.get("Resource", [])
            condition = statement.get("Condition", {})
            
            # Flag unrestricted access
            if actions == "*" and resources == "*" and not condition:
                issues.append(f"{policy_file}: Unrestricted allow *:* without conditions")
            
            # Flag broad wildcards without conditions
            if isinstance(actions, list):
                for action in actions:
                    if action.endswith(":*") and resources == "*" and not condition:
                        issues.append(f"{policy_file}: Broad action {action} on all resources")
    
    if issues:
        pytest.fail("Least privilege issues found:\n" + "\n".join(issues))


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

#!/usr/bin/env python3
"""
run_checks.py — evaluate an aws-audit snapshot against a chosen compliance framework.

Usage:
    python3 run_checks.py snapshot.json --framework cis -o findings.json
    # --framework in {cis, well_architected, soc2, iso27001, all}

    # To correct known false positives (a root user with credentials
    # centrally removed via AWS Organizations, a named break-glass/admin
    # role that is intentionally AdministratorAccess, a longer root-reuse
    # review window) pass an exceptions file - see
    # references/exceptions-and-exclusions.md for the schema, and
    # references/accepting-findings-process.md for how to decide what
    # belongs in one:
    python3 run_checks.py snapshot.json --framework cis --exceptions exceptions.json -o findings.json

Reads the JSON produced by collect_aws_data.py (or an equivalent hand-built file
matching its schema) and runs the 49 checks documented in
references/check-catalog.md. Any check whose required snapshot data is missing
is marked "skipped" rather than guessed at or silently dropped. A check that
ran, but on data where one of the API calls it depends on failed during
collection (the snapshot's collection_errors), is listed in the summary's
checks_incomplete: its results cover only what was collected, and a resource
the failed call would have returned is missing rather than passing.

One of those (default_vpc_exists) is best-practice-only: no CIS AWS
Foundations Benchmark, SOC 2, or ISO 27001 control actually requires deleting
a region's default VPC, so its "refs" for those three frameworks are an
informational note rather than a control ID - see check-catalog.md's footnote
and references/remediation-and-retesting.md's "Findings outside the audited
framework's scope." It still runs and reports under every framework; it just
doesn't masquerade as satisfying a control that doesn't exist. Several of the
detection, database, encryption and container checks have no CIS control
either, and carry the same kind of note (_NOT_CIS) for CIS only.

Findings carry one of three statuses: "pass", "fail", or "accepted" - the last
one only ever produced when an --exceptions file explicitly matches a finding
(a centrally-managed root user, a named admin principal on the accepted
list, or an accepted_findings rule for a specific check and resource). "accepted" findings are never silently dropped: they stay in the output
with the evidence and the exception's own justification note attached, so the
report can show them as deliberately risk-accepted rather than as open issues.

A "root credentials are centrally managed" claim (auto-detected or attested)
is never trusted on its own: root_mfa_enabled, root_hardware_mfa,
root_no_access_keys, root_not_used_routinely, and iam_credentials_unused_45d
(for the root row only) all corroborate it against the actual collected data
first - no login profile, no access keys, no MFA device - via
_root_has_no_usable_credentials(). If a claim and the data disagree, the
claim is not applied and the discrepancy itself is attached to that check's
evidence, loudly, rather than either silently passing or silently falling
back with no explanation.
"""

import argparse
import copy
import fnmatch
import hashlib
import inspect
import json
import os
import re
import sys
from datetime import datetime, timezone

from securityhub_map import SCOPE_NOTES, SECURITYHUB_CONTROLS
from tool_version import tool_version, version_problem


ADMIN_PORTS = [(22, 22), (3389, 3389)]

# refs value for a check with no CIS AWS Foundations Benchmark control: it
# still reports under --framework cis, stating the absence plainly (as
# default_vpc_exists does) rather than citing a control that doesn't exist.
_NOT_CIS = "Not in CIS v7.0.0 scope (AWS best practice)"


# ---------------------------------------------------------------------------
# Check metadata: title, area, severity, remediation, and cross-framework
# control references. Keep this in lockstep with references/check-catalog.md.
# ---------------------------------------------------------------------------
CHECKS_META = {
    "root_mfa_enabled": {
        "title": "Root user has MFA enabled",
        "area": "Root Account",
        "severity": "Critical",
        "remediation": "Sign in as root and attach a virtual or hardware MFA device via IAM console > Security Credentials.",
        "refs": {"cis": "2.5", "well_architected": "SEC01-BP02", "soc2": "CC6.1, CC6.6", "iso27001": "A.8.5"},
    },
    "root_hardware_mfa": {
        "title": "Root user uses a hardware MFA device",
        "area": "Root Account",
        "severity": "Medium",
        "remediation": "Remove the virtual MFA device from root and register a hardware MFA token or FIDO security key instead.",
        "refs": {"cis": "2.6", "well_architected": "SEC01-BP02", "soc2": "CC6.1", "iso27001": "A.8.5"},
    },
    "root_no_access_keys": {
        "title": "Root user has no access keys",
        "area": "Root Account",
        "severity": "Critical",
        "remediation": "Sign in as root, go to My Security Credentials > Access keys, and delete every listed key.",
        "refs": {"cis": "2.4", "well_architected": "SEC01-BP02", "soc2": "CC6.1, CC6.3", "iso27001": "A.8.2"},
    },
    "root_not_used_routinely": {
        "title": "Root user is not used for routine tasks",
        "area": "Root Account",
        "severity": "High",
        "remediation": "Create named IAM users/roles with MFA for daily admin work; reserve root for the narrow set of root-only tasks.",
        "refs": {"cis": "2.7", "well_architected": "SEC01-BP02", "soc2": "CC6.3", "iso27001": "A.8.2"},
    },
    "account_security_contact_registered": {
        "title": "Security alternate contact is registered",
        "area": "Root Account",
        "severity": "Low",
        "remediation": "aws account put-alternate-contact --alternate-contact-type SECURITY --email-address <alias> --name <team> --phone-number <number> --title 'Security Team'",
        "refs": {"cis": "2.3", "well_architected": "SEC01-BP02", "soc2": "CC6.2", "iso27001": "A.5.18"},
    },
    "iam_password_policy_length": {
        "title": "IAM password policy requires minimum length of 14+",
        "area": "IAM",
        "severity": "Medium",
        "remediation": "aws iam update-account-password-policy --minimum-password-length 14 (combine with other password-policy flags in one call).",
        "refs": {"cis": "2.8", "well_architected": "SEC02-BP01", "soc2": "CC6.1", "iso27001": "A.5.17"},
    },
    "iam_password_policy_reuse": {
        "title": "IAM password policy prevents password reuse",
        "area": "IAM",
        "severity": "Medium",
        "remediation": "aws iam update-account-password-policy --password-reuse-prevention 24",
        "refs": {"cis": "2.9", "well_architected": "SEC02-BP01", "soc2": "CC6.1", "iso27001": "A.5.17"},
    },
    "iam_user_mfa_console_access": {
        "title": "IAM users with console access have MFA enabled",
        "area": "MFA",
        "severity": "Critical",
        "remediation": "Have the user (or an admin) register an MFA device via aws iam enable-mfa-device or the IAM console.",
        "refs": {"cis": "2.10", "well_architected": "SEC02-BP01", "soc2": "CC6.1, CC6.6", "iso27001": "A.8.5"},
    },
    "iam_credentials_unused_45d": {
        "title": "No credentials unused for 45+ days",
        "area": "IAM",
        "severity": "Medium",
        "remediation": "Deactivate unused access keys (iam:UpdateAccessKey) or delete the login profile (iam:DeleteLoginProfile); remove the user if no longer needed.",
        "refs": {"cis": "2.11", "well_architected": "SEC02-BP05", "soc2": "CC6.3", "iso27001": "A.5.18"},
    },
    "iam_access_key_rotation_90d": {
        "title": "Access keys rotated within 90 days",
        "area": "IAM",
        "severity": "Medium",
        "remediation": "Create a new access key, migrate usage to it, then delete/deactivate the old one.",
        "refs": {"cis": "2.12", "well_architected": "SEC02-BP05", "soc2": "CC6.1", "iso27001": "A.5.17"},
    },
    "iam_permissions_via_group_only": {
        "title": "IAM users receive permissions only through groups",
        "area": "IAM",
        "severity": "Low",
        "remediation": "Move directly-attached/inline policies to a group, add the user to the group, then remove the direct policy from the user.",
        "refs": {"cis": "2.13", "well_architected": "SEC02-BP06", "soc2": "CC6.3", "iso27001": "A.5.15"},
    },
    "iam_no_full_admin_policy": {
        "title": "No IAM policy grants full *:* admin privileges where attached",
        "area": "IAM",
        "severity": "High",
        "remediation": "Detach the overly-broad policy and replace it with a least-privilege customer-managed policy.",
        "refs": {"cis": "2.14", "well_architected": "SEC03-BP02", "soc2": "CC6.3", "iso27001": "A.5.15, A.8.2"},
    },
    "iam_support_role_exists": {
        "title": "A dedicated support role exists for AWS Support incidents",
        "area": "IAM",
        "severity": "Low",
        "remediation": "Create an IAM role with an appropriate trust policy and attach the AWSSupportAccess managed policy.",
        "refs": {"cis": "2.15", "well_architected": "SEC02-BP02", "soc2": "CC6.2", "iso27001": "A.8.2"},
    },
    "s3_block_public_access": {
        "title": "S3 Block Public Access is enabled (account and bucket level)",
        "area": "S3",
        "severity": "Critical",
        "remediation": "aws s3control put-public-access-block (account level) and aws s3api put-public-access-block (per bucket) with all four flags true.",
        "refs": {"cis": "3.1.4", "well_architected": "SEC03-BP07", "soc2": "CC6.1, CC6.6", "iso27001": "A.5.15"},
    },
    "s3_bucket_https_only": {
        "title": "S3 bucket policy denies non-HTTPS requests",
        "area": "S3",
        "severity": "Medium",
        "remediation": "Add a bucket policy Deny statement keyed on aws:SecureTransport=false for all principals/actions.",
        "refs": {"cis": "3.1.1", "well_architected": "SEC08-BP04", "soc2": "CC6.7", "iso27001": "A.8.24"},
    },
    "s3_bucket_mfa_delete": {
        "title": "S3 bucket has MFA Delete enabled",
        "area": "S3",
        "severity": "Low",
        "remediation": "Enable versioning and MFA Delete via the root user: aws s3api put-bucket-versioning --versioning-configuration Status=Enabled,MFADelete=Enabled --mfa '<device-arn> <code>'.",
        "refs": {"cis": "3.1.2", "well_architected": "SEC08-BP04", "soc2": "CC6.7", "iso27001": "A.8.24"},
    },
    "s3_bucket_logging_enabled": {
        "title": "S3 bucket has access logging enabled",
        "area": "S3",
        "severity": "Medium",
        "remediation": ("Enable S3 server access logging on the bucket, delivered to a dedicated, access-restricted "
                        "log bucket. CloudTrail S3 data events record object-level API calls but don't satisfy "
                        "this check."),
        # CIS 4.8/4.9 are object-level logging through CloudTrail data
        # events, not server access logging, and no CIS v7.0.0 control asks
        # for server access logging on every bucket (4.4 covers the
        # CloudTrail bucket only; see cloudtrail_bucket_access_logging).
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC04-BP01", "soc2": "CC7.1", "iso27001": "A.8.15"},
    },
    "cloudtrail_multi_region_enabled": {
        "title": "A multi-region CloudTrail trail is enabled and logging",
        "area": "CloudTrail / Logging",
        "severity": "Critical",
        "remediation": "aws cloudtrail create-trail --is-multi-region-trail, then aws cloudtrail start-logging.",
        "refs": {"cis": "4.1", "well_architected": "SEC04-BP01", "soc2": "CC7.1, CC7.2", "iso27001": "A.8.15"},
    },
    "cloudtrail_log_file_validation": {
        "title": "CloudTrail log file validation is enabled",
        "area": "CloudTrail / Logging",
        "severity": "Medium",
        "remediation": "aws cloudtrail update-trail --enable-log-file-validation",
        "refs": {"cis": "4.2", "well_architected": "SEC04-BP01", "soc2": "CC7.1", "iso27001": "A.5.28"},
    },
    "cloudtrail_bucket_access_logging": {
        "title": "The CloudTrail S3 bucket itself has access logging enabled",
        "area": "CloudTrail / Logging",
        "severity": "Medium",
        "remediation": "aws s3api put-bucket-logging on the CloudTrail destination bucket, targeting a separate log bucket.",
        "refs": {"cis": "4.4", "well_architected": "SEC04-BP02", "soc2": "CC6.1", "iso27001": "A.8.15"},
    },
    "cloudtrail_kms_encryption": {
        "title": "CloudTrail logs are encrypted at rest with a KMS CMK",
        "area": "CloudTrail / Logging",
        "severity": "Medium",
        "remediation": "aws cloudtrail update-trail --kms-key-id <key-arn> (grant CloudTrail the needed key-policy permissions).",
        "refs": {"cis": "4.5", "well_architected": "SEC04-BP01", "soc2": "CC6.1", "iso27001": "A.8.24"},
    },
    "vpc_flow_logs_enabled": {
        "title": "Every VPC has flow logging enabled",
        "area": "Security Groups / VPC",
        "severity": "Medium",
        "remediation": "aws ec2 create-flow-logs --resource-type VPC --resource-ids <vpc-id> --traffic-type ALL ...",
        "refs": {"cis": "4.7", "well_architected": "SEC04-BP01", "soc2": "CC7.2", "iso27001": "A.8.16"},
    },
    "sg_no_open_admin_ports_ipv4": {
        "title": "No security group allows 0.0.0.0/0 ingress to admin ports",
        "area": "Security Groups / VPC",
        "severity": "Critical",
        "remediation": "aws ec2 revoke-security-group-ingress to remove/narrow the rule; use a bastion or SSM Session Manager instead.",
        "refs": {"cis": "6.3", "well_architected": "SEC05-BP02", "soc2": "CC6.1, CC6.6", "iso27001": "A.8.20"},
    },
    "sg_no_open_admin_ports_ipv6": {
        "title": "No security group allows ::/0 ingress to admin ports",
        "area": "Security Groups / VPC",
        "severity": "Critical",
        "remediation": "Same as the IPv4 variant, via aws ec2 revoke-security-group-ingress targeting the IPv6 range entry.",
        "refs": {"cis": "6.4", "well_architected": "SEC05-BP02", "soc2": "CC6.1, CC6.6", "iso27001": "A.8.20"},
    },
    "sg_default_restricts_traffic": {
        "title": "The default security group of every VPC restricts all traffic",
        "area": "Security Groups / VPC",
        "severity": "Low",
        "remediation": "Move resources off the default security group, then strip all ingress/egress rules from it.",
        "refs": {"cis": "6.5", "well_architected": "SEC05-BP01", "soc2": "CC6.1", "iso27001": "A.8.20"},
    },
    "ec2_imdsv2_required": {
        "title": "EC2 instances require IMDSv2",
        "area": "Security Groups / VPC",
        "severity": "Medium",
        "remediation": "aws ec2 modify-instance-metadata-options --http-tokens required --http-endpoint enabled; set this as the default for new launches.",
        "refs": {"cis": "6.7", "well_architected": "SEC05-BP02", "soc2": "CC6.1", "iso27001": "A.8.20"},
    },
    "default_vpc_exists": {
        "title": "No unmanaged default VPC remains in this region",
        "area": "Security Groups / VPC",
        "severity": "Low",
        "remediation": "If this default VPC is not in active, documented use: terminate/detach anything still attached to it, delete its default subnets and internet gateway, then `aws ec2 delete-vpc --vpc-id <vpc-id>` (AWS requires the VPC to be empty first - work bottom-up: ENIs/instances, then the IGW, then the subnets, then the VPC). If it IS intentionally retained and in use, document that decision rather than leaving it as an unreviewed, auto-created default - see references/remediation-and-retesting.md.",
        # No CIS AWS Foundations Benchmark, SOC 2, or ISO 27001 control specifically
        # requires deleting the default VPC - it's an AWS best practice (every default
        # VPC ships with public subnets and an internet gateway pre-attached, which is
        # the opposite of intentional network layering), not a framework control. Track
        # it as informational for those three rather than fabricating a control ID; see
        # check-catalog.md's footnote and remediation-and-retesting.md's "Findings
        # outside the audited framework's scope."
        "refs": {
            "cis": "Not in CIS v7.0.0 scope (AWS best practice)",
            "well_architected": "SEC05-BP01",
            "soc2": "Not a TSC control (AWS best practice)",
            "iso27001": "Not a specific Annex A control (AWS best practice)",
        },
    },

    # --- Detection & Monitoring ---------------------------------------------
    "guardduty_enabled": {
        "title": "GuardDuty is enabled in every collected region",
        "area": "Detection & Monitoring",
        "severity": "High",
        "remediation": "aws guardduty create-detector --enable --region <region> (or enable it organization-wide from the GuardDuty delegated administrator).",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC04-BP03", "soc2": "CC7.2", "iso27001": "A.8.16"},
    },
    "securityhub_enabled": {
        "title": "Security Hub is enabled in every collected region",
        "area": "Detection & Monitoring",
        "severity": "Medium",
        "remediation": "aws securityhub enable-security-hub --enable-default-standards --region <region> (or from the Security Hub delegated administrator with central configuration).",
        "refs": {"cis": "5.16", "well_architected": "SEC04-BP02", "soc2": "CC7.2, CC7.3", "iso27001": "A.8.16"},
    },
    "inspector_enabled": {
        "title": "Inspector scans EC2, ECR and Lambda in every collected region",
        "area": "Detection & Monitoring",
        "severity": "Medium",
        "remediation": "aws inspector2 enable --resource-types EC2 ECR LAMBDA --region <region> (or from the Inspector delegated administrator).",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC06-BP01", "soc2": "CC7.1", "iso27001": "A.8.8"},
    },
    "access_analyzer_enabled": {
        "title": "IAM Access Analyzer (external access) is active in every collected region",
        "area": "Detection & Monitoring",
        "severity": "Medium",
        "remediation": "aws accessanalyzer create-analyzer --analyzer-name <name> --type ACCOUNT --region <region> (an ORGANIZATION analyzer in the management or delegated administrator account also covers this account; record it under accepted_findings with that evidence).",
        "refs": {"cis": "2.20", "well_architected": "SEC03-BP07", "soc2": "CC6.1, CC6.3", "iso27001": "A.5.15"},
    },
    "config_recorder_enabled": {
        "title": "AWS Config records all supported resource types in every collected region",
        "area": "Detection & Monitoring",
        "severity": "Medium",
        "remediation": "Create a configuration recorder with allSupported=true (includeGlobalResourceTypes=true in one region), a delivery channel, and start it: aws configservice put-configuration-recorder / put-delivery-channel / start-configuration-recorder. The repo's cloudformation/EnableAWSConfig.yml does this.",
        "refs": {"cis": "4.3", "well_architected": "SEC04-BP01", "soc2": "CC7.1, CC8.1", "iso27001": "A.8.9"},
    },
    "cloudwatch_log_group_retention": {
        "title": "CloudWatch log groups keep logs for at least 365 days",
        "area": "Detection & Monitoring",
        "severity": "Low",
        "remediation": "aws logs put-retention-policy --log-group-name <name> --retention-in-days 365 (or longer, or export to S3 with a lifecycle policy that meets the retention requirement).",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC04-BP02", "soc2": "CC7.2", "iso27001": "A.8.15"},
    },

    # --- Databases ----------------------------------------------------------
    "rds_instance_not_public": {
        "title": "RDS instances are not publicly accessible",
        "area": "Databases",
        "severity": "High",
        "remediation": "aws rds modify-db-instance --db-instance-identifier <id> --no-publicly-accessible --apply-immediately, and keep the instance in private subnets.",
        "refs": {"cis": "3.3.3", "well_architected": "SEC05-BP01", "soc2": "CC6.1, CC6.6", "iso27001": "A.8.20"},
    },
    "rds_storage_encrypted": {
        "title": "RDS instances and clusters are encrypted at rest",
        "area": "Databases",
        "severity": "High",
        "remediation": "Encryption can't be turned on in place: snapshot the database, copy the snapshot with --kms-key-id, restore from the encrypted copy, and cut over.",
        "refs": {"cis": "3.3.1", "well_architected": "SEC08-BP02", "soc2": "CC6.1", "iso27001": "A.8.24"},
    },
    "rds_backup_retention_7d": {
        "title": "RDS automated backups are kept for at least 7 days",
        "area": "Databases",
        "severity": "Medium",
        "remediation": "aws rds modify-db-instance (or modify-db-cluster) --backup-retention-period 7 (or what the backup policy requires).",
        "refs": {"cis": _NOT_CIS, "well_architected": "REL09-BP03 (Reliability pillar)", "soc2": "CC7.5, CC9.1", "iso27001": "A.8.13"},
    },
    "rds_deletion_protection": {
        "title": "RDS instances and clusters have deletion protection on",
        "area": "Databases",
        "severity": "Low",
        "remediation": "aws rds modify-db-instance (or modify-db-cluster) --deletion-protection.",
        "refs": {"cis": _NOT_CIS, "well_architected": "REL09-BP01 (Reliability pillar)", "soc2": "CC7.5, CC9.1", "iso27001": "A.8.13"},
    },
    "rds_snapshot_not_public": {
        "title": "RDS manual snapshots are not shared publicly",
        "area": "Databases",
        "severity": "Critical",
        "remediation": "aws rds modify-db-snapshot-attribute (or modify-db-cluster-snapshot-attribute) --attribute-name restore --values-to-remove all.",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC03-BP07", "soc2": "CC6.1, CC6.6, CC6.7", "iso27001": "A.8.3, A.8.12"},
    },
    "dynamodb_pitr_enabled": {
        "title": "DynamoDB tables have point-in-time recovery on",
        "area": "Databases",
        "severity": "Medium",
        "remediation": "aws dynamodb update-continuous-backups --table-name <name> --point-in-time-recovery-specification PointInTimeRecoveryEnabled=true",
        "refs": {"cis": _NOT_CIS, "well_architected": "REL09-BP03 (Reliability pillar)", "soc2": "CC7.5, CC9.1", "iso27001": "A.8.13"},
    },
    "elasticache_encryption_at_rest": {
        "title": "ElastiCache clusters are encrypted at rest",
        "area": "Databases",
        "severity": "Medium",
        "remediation": "At-rest encryption is set at creation: create a new replication group with --at-rest-encryption-enabled from a backup, then cut over.",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC08-BP02", "soc2": "CC6.1", "iso27001": "A.8.24"},
    },
    "elasticache_encryption_in_transit": {
        "title": "ElastiCache clusters encrypt data in transit",
        "area": "Databases",
        "severity": "Medium",
        "remediation": "aws elasticache modify-replication-group --transit-encryption-enabled --transit-encryption-mode preferred, move clients to TLS, then set the mode to required.",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC09-BP02", "soc2": "CC6.7", "iso27001": "A.8.24"},
    },

    # --- Encryption & Secrets -----------------------------------------------
    "kms_cmk_rotation_enabled": {
        "title": "Customer-managed KMS keys have automatic rotation on",
        "area": "Encryption & Secrets",
        "severity": "Medium",
        "remediation": "aws kms enable-key-rotation --key-id <key-id> (symmetric keys with AWS-generated key material only).",
        "refs": {"cis": "4.6", "well_architected": "SEC08-BP01", "soc2": "CC6.1", "iso27001": "A.8.24"},
    },
    "secrets_rotation_enabled": {
        "title": "Secrets Manager secrets are rotated automatically or within the policy period",
        "area": "Encryption & Secrets",
        "severity": "Medium",
        "remediation": "aws secretsmanager rotate-secret --secret-id <id> --rotation-lambda-arn <arn> --rotation-rules AutomaticallyAfterDays=90 (or managed rotation for RDS/Redshift/DocumentDB credentials). Secrets that can't rotate automatically need a documented manual rotation, recorded under accepted_findings.",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC02-BP03", "soc2": "CC6.1", "iso27001": "A.5.17"},
    },
    "resource_policy_no_public_principal": {
        "title": "KMS key, secret, ECR repository and SNS topic policies don't allow Principal \"*\"",
        "area": "Encryption & Secrets",
        "severity": "High",
        "remediation": "Replace Principal \"*\" with the specific account or role ARNs, or add a condition that scopes it (aws:PrincipalOrgID, aws:SourceAccount, aws:SourceArn, aws:SourceVpce).",
        "refs": {"cis": "2.21", "well_architected": "SEC03-BP07", "soc2": "CC6.1, CC6.3, CC6.6", "iso27001": "A.5.15, A.8.3"},
    },
    "ebs_default_encryption": {
        "title": "EBS encryption by default is on in every collected region",
        "area": "Encryption & Secrets",
        "severity": "Medium",
        "remediation": "aws ec2 enable-ebs-encryption-by-default --region <region>",
        "refs": {"cis": "3.2.1", "well_architected": "SEC08-BP02", "soc2": "CC6.1", "iso27001": "A.8.24"},
    },
    "ebs_volume_encrypted": {
        "title": "EBS volumes are encrypted",
        "area": "Encryption & Secrets",
        "severity": "Medium",
        "remediation": "Snapshot the volume, copy the snapshot with --encrypted, create a volume from the copy, and swap it in (stop the instance for a root volume).",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC08-BP02", "soc2": "CC6.1", "iso27001": "A.8.24"},
    },
    "ebs_snapshot_not_public": {
        "title": "No EBS snapshot is publicly restorable",
        "area": "Encryption & Secrets",
        "severity": "Critical",
        "remediation": "aws ec2 modify-snapshot-attribute --snapshot-id <id> --attribute createVolumePermission --operation-type remove --group-names all; then aws ec2 enable-snapshot-block-public-access --state block-all-sharing.",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC03-BP07", "soc2": "CC6.1, CC6.6, CC6.7", "iso27001": "A.8.3, A.8.12"},
    },

    # --- Containers ---------------------------------------------------------
    "ecr_image_scanning": {
        "title": "ECR repositories are scanned for vulnerabilities",
        "area": "Containers",
        "severity": "Medium",
        "remediation": "Turn on Inspector enhanced scanning for ECR (aws inspector2 enable --resource-types ECR), or set a registry scanning rule: aws ecr put-registry-scanning-configuration --scan-type ENHANCED --rules '[{\"scanFrequency\":\"CONTINUOUS_SCAN\",\"repositoryFilters\":[{\"filter\":\"*\",\"filterType\":\"WILDCARD\"}]}]'.",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC06-BP01", "soc2": "CC7.1", "iso27001": "A.8.8"},
    },
    "ecr_tag_immutability": {
        "title": "ECR repositories have immutable image tags",
        "area": "Containers",
        "severity": "Low",
        "remediation": "aws ecr put-image-tag-mutability --repository-name <name> --image-tag-mutability IMMUTABLE (deploy by digest or unique tags, not :latest).",
        "refs": {"cis": _NOT_CIS, "well_architected": "SEC11-BP06", "soc2": "CC8.1", "iso27001": "A.8.32"},
    },

    # --- Regional Footprint -------------------------------------------------
    # Evaluated only when engagement-info.md declares Operating Regions. One
    # result per collected region outside them; computed after every other
    # check, because internet exposure comes from their findings.
    "resources_outside_operating_regions": {
        "title": "No resources exist outside the declared operating regions",
        "area": "Regional Footprint",
        "severity": "Medium",
        "remediation": "Find the owner of each listed resource. Delete or migrate anything that shouldn't be there; if the region is genuinely in use, add it to Operating Regions in engagement-info.md. Then deny the unused regions with an organization SCP on aws:RequestedRegion (exempting global services) so nothing new can be created there.",
        # SOC 2 CC6.1's points of focus include identifying and managing the
        # inventory of information assets; ISO 27001 A.5.9 is the asset
        # inventory and A.8.3 names deny policies for unapproved regions.
        # Neither CIS v7.0.0 nor the Well-Architected Security Pillar has a
        # specific control for it, so those are informational, as for
        # default_vpc_exists.
        "refs": {
            "cis": _NOT_CIS,
            "well_architected": "Not a specific SEC best practice (AWS best practice)",
            "soc2": "CC6.1",
            "iso27001": "A.5.9, A.8.3",
        },
    },
}

FRAMEWORK_KEYS = {"cis", "well_architected", "soc2", "iso27001"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _covers_port(from_port, to_port, protocol, target_port):
    """Does this permission's port range (with its protocol) cover target_port?"""
    if protocol == "-1":
        return True
    if from_port is None or to_port is None:
        return False
    return from_port <= target_port <= to_port


def _rule_open_to(perm, cidr_key, wildcard_cidr):
    return any(r.get("CidrIp" if cidr_key == "ipv4" else "CidrIpv6") == wildcard_cidr
               for r in perm.get("IpRanges" if cidr_key == "ipv4" else "Ipv6Ranges", []))


def _sg_open_to_admin_ports(security_groups, cidr_key, wildcard_cidr):
    """Return list of (group_id, port) tuples where the SG is open to wildcard_cidr on an admin port."""
    findings = []
    for sg in security_groups:
        for perm in sg.get("ip_permissions", []):
            protocol = perm.get("IpProtocol", "-1")
            from_port = perm.get("FromPort")
            to_port = perm.get("ToPort")
            if not _rule_open_to(perm, cidr_key, wildcard_cidr):
                continue
            for admin_from, admin_to in ADMIN_PORTS:
                if protocol == "-1" or (
                    from_port is not None and to_port is not None
                    and from_port <= admin_to and to_port >= admin_from
                ):
                    findings.append((sg["group_id"], admin_from))
    return findings


def _reference_now(snap):
    """Reference 'current time' for age calculations: the snapshot's own
    collected_at timestamp if present, otherwise wall-clock time. Anchoring to
    collected_at keeps age-based checks (45-day unused, 90-day rotation)
    deterministic for a given snapshot regardless of when run_checks.py is
    actually executed."""
    collected_at = snap.get("collected_at")
    if collected_at:
        try:
            return datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def load_exceptions(path):
    """Load an --exceptions file. See references/exceptions-and-exclusions.md
    for the schema. Returns {} if path is None."""
    if not path:
        return {}
    with open(path) as f:
        return json.load(f)


def _root_has_no_usable_credentials(snap):
    """Direct evidence from the collected data (never from the exceptions
    file) of whether root genuinely has no usable sign-in path: no console
    login profile (password), no access keys, no MFA device. Returns
    (ok: bool, detail: str). ok is True only when all three are absent -
    this is the actual substance behind a "root credentials are centrally
    managed" claim, not a substitute for it. A claim can be true in spirit
    (org-wide root management is configured) while being stale or
    incomplete for this specific account (e.g. management was enabled
    after this account already had a root access key), so the claim alone
    is never enough to flip these checks to "pass"."""
    iam = snap.get("iam", {})
    account_summary = iam.get("account_summary", {})
    rows = iam.get("credential_report") or []
    root_row = next((r for r in rows if r.get("user") == "<root_account>"), None)

    problems = []

    if root_row is not None and "password_enabled" in root_row:
        has_password = str(root_row["password_enabled"]).lower() == "true"
    else:
        has_password = bool(account_summary.get("AccountPasswordPresent"))
    if has_password:
        problems.append("root has a console login profile (password) set")

    if "root_access_keys_present" in iam:
        has_keys = bool(iam["root_access_keys_present"])
    else:
        has_keys = bool(account_summary.get("AccountAccessKeysPresent"))
    if has_keys:
        problems.append("root has at least one access key present")

    if "root_mfa_enabled" in iam:
        has_mfa = bool(iam["root_mfa_enabled"])
    else:
        has_mfa = bool(account_summary.get("AccountMFAEnabled"))
    if has_mfa:
        problems.append("root has an MFA device registered")

    if problems:
        return False, "; ".join(problems)
    return True, "no login profile, no access keys, no MFA device"


def _root_centrally_managed(snap, exceptions):
    """Is this account's root user credentials centrally managed via AWS
    Organizations (deleted/disabled org-wide, not just locally hardened)?
    Returns (is_managed: bool, evidence_note: str | None, contradiction: str | None).

    A claim of central management can come from two places:
      1. Auto-detected: collect_aws_data.py successfully called
         iam:ListOrganizationsFeatures (only possible when it ran from the
         Organizations management account or IAM's delegated administrator)
         and RootCredentialsManagement was in the enabled-features list.
      2. Attested: the person running the audit confirmed it out-of-band
         (e.g. by checking from the management account) and recorded that in
         --exceptions as root_credentials_centrally_managed.attested=true.
    Auto-detection is preferred when both are present, since it's not relying
    on an unverified human claim; attestation exists because most audits run
    from inside the member account being audited, where the API genuinely
    cannot be called (AccountNotManagementOrDelegatedAdministrator) and no
    amount of re-trying will produce a different answer.

    Neither source is trusted on its own. A claim only results in
    is_managed=True when it's corroborated by _root_has_no_usable_credentials:
    no login profile, no access keys, no MFA device. If a claim exists but
    the data disagrees with it, is_managed is False (the normal check logic
    runs, exactly as if no claim had been made) and `contradiction` carries
    an explanation to attach to that check's evidence - so a stale or
    incomplete attestation shows up as a loud, specific discrepancy instead
    of either silently passing or silently falling back with no explanation.
    """
    org = snap.get("organization") or {}
    claimed = False
    claim_note = None
    if org.get("root_credentials_management_queryable") and org.get("root_credentials_management_enabled") is True:
        claimed = True
        claim_note = (
            f"Auto-detected via iam:ListOrganizationsFeatures (org {org.get('organization_id')}): "
            "RootCredentialsManagement is enabled."
        )
    else:
        attestation = (exceptions or {}).get("root_credentials_centrally_managed") or {}
        if attestation.get("attested") is True:
            by = attestation.get("attested_by", "unspecified")
            when = attestation.get("attested_date", "unspecified date")
            note = attestation.get("note", "")
            claimed = True
            claim_note = f"Attested by {by} on {when} (not auto-verifiable from this account): {note}".rstrip(": ")

    if not claimed:
        return False, None, None

    evidence_ok, detail = _root_has_no_usable_credentials(snap)
    if evidence_ok:
        return True, claim_note, None

    contradiction = (
        f"{claim_note} However, collected data contradicts this: {detail}. "
        "Not applying the exception - treating as a real finding until this is resolved "
        "(either central management wasn't actually applied here or has drifted, or the "
        "exceptions file needs correcting)."
    )
    return False, None, contradiction


def _admin_acceptance(entry):
    """The acceptance record for an accepted_admin_principals match: a
    principal that is an administrator by design, not a risk accepted in
    place of a fix, so it doesn't block a passing audit result."""
    return {"kind": "expected_admin_principal", "note": entry.get("note", ""), "pattern": entry.get("pattern")}


def _match_accepted_admin_principal(name, arn, exceptions):
    """Check `name` (a role/user name) and `arn` against the
    accepted_admin_principals list in --exceptions. Returns the matching
    exception entry dict (with its "note") or None."""
    for entry in (exceptions or {}).get("accepted_admin_principals", []):
        pattern = entry.get("pattern")
        if not pattern:
            continue
        match_field = name if entry.get("match", "name") == "name" else arn
        if match_field and re.search(pattern, match_field):
            return entry
    return None


# Checks that accepted_findings rules may not touch. The root checks have
# their own corroborated path (_root_centrally_managed), and admin-policy
# findings have accepted_admin_principals - a generic rule would let either
# skip its stricter checks.
ACCEPTED_FINDINGS_FORBIDDEN_CHECKS = {
    "root_mfa_enabled",
    "root_hardware_mfa",
    "root_no_access_keys",
    "root_not_used_routinely",
    "iam_no_full_admin_policy",
}
ACCEPTED_FINDINGS_REQUIRED_FIELDS = ("check_id", "resource", "note", "approved_by", "approved_date", "review_by")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _parse_iso_date(value):
    """Return a date for a strict YYYY-MM-DD string, else None. Stricter than
    date.fromisoformat, which also accepts forms like 20270401."""
    if not isinstance(value, str) or not ISO_DATE_RE.match(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        return None


def _validate_root_attestation(exceptions):
    """Drop a root_credentials_centrally_managed attestation whose
    attested_date isn't YYYY-MM-DD, so an undated claim is never applied.
    Returns (exceptions, warnings); the input dict is not modified."""
    attestation = (exceptions or {}).get("root_credentials_centrally_managed") or {}
    if attestation.get("attested") is not True or _parse_iso_date(attestation.get("attested_date")):
        return exceptions, []
    cleaned = {k: v for k, v in exceptions.items() if k != "root_credentials_centrally_managed"}
    return cleaned, [
        f"root_credentials_centrally_managed not applied: attested_date "
        f"{attestation.get('attested_date')!r} is not a YYYY-MM-DD date."
    ]


BREAK_GLASS_REQUIRED_FIELDS = ("signed_in_at", "performed_by", "reason", "approved_by", "approved_date",
                               "evidence", "sha256")


def _parse_timestamp(value):
    """A timezone-aware datetime from an ISO 8601 timestamp, or None."""
    try:
        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return ts if ts.tzinfo else None


def _validate_break_glass_events(exceptions, base_dir):
    """Keep only root_break_glass_events entries that are complete, dated,
    and backed by an evidence file that matches its sha256. Returns
    (exceptions, warnings); the input dict is not modified. Each kept entry
    gains "_at", its parsed signed_in_at."""
    entries = (exceptions or {}).get("root_break_glass_events")
    if not entries:
        return exceptions, []
    warnings, valid = [], []
    for i, e in enumerate(entries):
        label = f"root_break_glass_events[{i}] ({e.get('signed_in_at')})"
        missing = [f for f in BREAK_GLASS_REQUIRED_FIELDS if not str(e.get(f) or "").strip()]
        reason = None
        if missing:
            reason = f"missing required field(s): {', '.join(missing)}"
        elif not _parse_timestamp(e["signed_in_at"]):
            reason = (f"signed_in_at {e['signed_in_at']!r} must be the credential report's password_last_used "
                      "timestamp, with its time zone (e.g. 2026-11-16T02:07:04Z)")
        elif not _parse_iso_date(e["approved_date"]):
            reason = f"approved_date {e['approved_date']!r} is not a YYYY-MM-DD date"
        elif base_dir is None:
            reason = "the evidence file can't be checked without the exceptions file's location"
        else:
            path = os.path.join(base_dir, e["evidence"])
            if not os.path.isfile(path):
                reason = f"evidence file {e['evidence']} not found next to the exceptions file"
            elif _sha256(path) != str(e["sha256"]).lower():
                reason = f"evidence file {e['evidence']} doesn't match its sha256"
        if reason:
            warnings.append(f"{label} not applied: {reason}.")
            continue
        valid.append({**e, "_at": _parse_timestamp(e["signed_in_at"])})
    return {**exceptions, "root_break_glass_events": valid}, warnings


# Manual secret rotation (manual_rotation in --exceptions). The periods
# apply when the organization's Information Security Policy doesn't set its
# own: annual for secrets, 90 days for anything that holds an access key.
MANUAL_ROTATION_DEFAULT_DAYS = 365
MANUAL_ROTATION_ACCESS_KEY_DAYS = 90
MANUAL_ROTATION_POLICY_FIELDS = ("title", "approved_date", "document", "sha256")
# A secret whose name or description matches this holds an access key: an
# IAM access key copy (Account_<id>_User_<name>_AccessKey), a key ID, or an
# AWS credential pair.
ACCESS_KEY_PATTERN = re.compile(
    r"access[\s_.-]?key|secret[\s_.-]?access|\bAKIA[0-9A-Z]{12,}|aws[\s_.-]?credential", re.IGNORECASE)


def _positive_days(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validate_manual_rotation(exceptions, base_dir):
    """Keep a manual_rotation block only when it names the Information
    Security Policy (title, approved_date, and a document under evidence/
    that matches its sha256) and its periods are positive whole days. An
    invalid rule is dropped on its own. Returns (exceptions, warnings); the
    input dict is not modified."""
    block = (exceptions or {}).get("manual_rotation")
    if not block:
        return exceptions, []
    policy = block.get("policy") or {}
    reason = None
    missing = [f for f in MANUAL_ROTATION_POLICY_FIELDS if not str(policy.get(f) or "").strip()]
    if missing:
        reason = f"policy is missing required field(s): {', '.join(missing)}"
    elif not _parse_iso_date(policy["approved_date"]):
        reason = f"policy approved_date {policy['approved_date']!r} is not a YYYY-MM-DD date"
    elif base_dir is None:
        reason = "the policy document can't be checked without the exceptions file's location"
    else:
        path = os.path.join(base_dir, policy["document"])
        if not os.path.isfile(path):
            reason = f"policy document {policy['document']} not found next to the exceptions file"
        elif _sha256(path) != str(policy["sha256"]).lower():
            reason = f"policy document {policy['document']} doesn't match its sha256"
    for key in ("max_age_days", "access_key_max_age_days"):
        if not reason and key in block and not _positive_days(block[key]):
            reason = f"{key} {block[key]!r} must be a whole number of days greater than 0"
    if reason:
        cleaned = {k: v for k, v in exceptions.items() if k != "manual_rotation"}
        return cleaned, [f"manual_rotation not applied: {reason}."]
    warnings, rules = [], []
    for i, rule in enumerate(block.get("rules") or []):
        label = f"manual_rotation.rules[{i}] ({rule.get('resource')})"
        pattern = str(rule.get("resource") or "")
        if not pattern.startswith("^"):
            warnings.append(f"{label} not applied: resource must be a regex anchored with ^.")
            continue
        try:
            compiled = re.compile(pattern)
        except re.error as e:
            warnings.append(f"{label} not applied: invalid regex: {e}.")
            continue
        if not _positive_days(rule.get("max_age_days")):
            warnings.append(f"{label} not applied: max_age_days must be a whole number of days greater than 0.")
            continue
        if not str(rule.get("source") or "").strip():
            warnings.append(f"{label} not applied: source (the policy section that sets this period) is required.")
            continue
        rules.append({**rule, "_re": compiled})
    return {**exceptions, "manual_rotation": {**block, "rules": rules}}, warnings


def _policy_name(manual):
    p = manual["policy"]
    return f"{p['title']}" + (f" v{p['version']}" if p.get("version") else "") + f", approved {p['approved_date']}"


def _manual_rotation_period(secret, resource, manual):
    """(max age in days, where it comes from) for a secret under manual
    rotation. First match wins: a rule for this secret, then the access-key
    period if the name or description looks like one, then the default."""
    for rule in manual.get("rules") or []:
        if rule["_re"].search(resource):
            return rule["max_age_days"], f"{_policy_name(manual)}, {rule['source']}"
    text = f"{secret.get('name') or ''} {secret.get('description') or ''}"
    if ACCESS_KEY_PATTERN.search(text):
        if "access_key_max_age_days" in manual:
            return manual["access_key_max_age_days"], f"{_policy_name(manual)}, access key period"
        return MANUAL_ROTATION_ACCESS_KEY_DAYS, f"90-day default for access keys; the {_policy_name(manual)}, sets no period"
    if "max_age_days" in manual:
        return manual["max_age_days"], f"{_policy_name(manual)}"
    return MANUAL_ROTATION_DEFAULT_DAYS, f"annual default; the {_policy_name(manual)}, sets no period"


def _unmatched_manual_rotation_rules(snap, exceptions):
    """Warnings for manual_rotation rules that match no secret."""
    rules = ((exceptions or {}).get("manual_rotation") or {}).get("rules") or []
    secrets = (snap.get("secretsmanager") or {}).get("secrets") or []
    names = [f"{s.get('name')} ({s.get('region')})" for s in secrets]
    return [f"manual_rotation.rules ({r['resource']}) matched no secret; it may have been renamed or deleted."
            for r in rules if not any(r["_re"].search(n) for n in names)]


def _unmatched_break_glass(snap, exceptions):
    """Warnings for valid root_break_glass_events entries that don't name
    root's last sign-in in this snapshot: root signed in again since, or the
    timestamp was copied wrong. Only the last sign-in is in the credential
    report, so only one entry can apply to a given snapshot."""
    events = (exceptions or {}).get("root_break_glass_events") or []
    if not events:
        return []
    rows = (snap.get("iam") or {}).get("credential_report") or []
    root = next((r for r in rows if r.get("user") == "<root_account>"), {})
    last = _parse_timestamp(root.get("password_last_used"))
    return [f"root_break_glass_events entry for {e['signed_in_at']} doesn't match root's last sign-in "
            f"({root.get('password_last_used') or 'none recorded'}); it isn't applied. Root may have signed in "
            "again since."
            for e in events if e["_at"] != last]


def _break_glass_event(value, exceptions):
    """The root_break_glass_events entry documenting a root sign-in at
    `value` (the credential report's password_last_used), or None. Matched
    on the exact timestamp, so a later sign-in isn't covered."""
    ts = _parse_timestamp(value)
    if ts is None:
        return None
    return next((e for e in (exceptions or {}).get("root_break_glass_events") or [] if e.get("_at") == ts), None)


def _validate_accepted_finding_rule(rule):
    """Return a reason string if an accepted_findings rule must not be
    applied, or None if it's usable. Invalid rules are reported, never
    silently applied or silently dropped."""
    missing = [f for f in ACCEPTED_FINDINGS_REQUIRED_FIELDS if not str(rule.get(f) or "").strip()]
    if missing:
        return f"missing required field(s): {', '.join(missing)}"
    check_id = rule["check_id"]
    if check_id in ACCEPTED_FINDINGS_FORBIDDEN_CHECKS:
        alt = ("accepted_admin_principals" if check_id == "iam_no_full_admin_policy"
               else "root_credentials_centrally_managed, or root_break_glass_events for a documented emergency sign-in"
               if check_id == "root_not_used_routinely" else "root_credentials_centrally_managed")
        return f"{check_id} can't be accepted this way; use {alt}"
    if check_id not in CHECKS_META:
        return f"unknown check_id {check_id!r} (see references/check-catalog.md)"
    pattern = rule["resource"]
    if not pattern.startswith("^"):
        return f"resource pattern {pattern!r} must be anchored with ^"
    try:
        compiled = re.compile(pattern)
    except re.error as e:
        return f"resource pattern {pattern!r} is not a valid regex: {e}"
    if compiled.fullmatch(""):
        return f"resource pattern {pattern!r} matches an empty string; it's too broad"
    if check_id == "iam_credentials_unused_45d" and compiled.search("<root_account>"):
        return "the root row of iam_credentials_unused_45d can't be accepted this way; use root_credentials_centrally_managed"
    for field in ("approved_date", "review_by"):
        if not _parse_iso_date(rule[field]):
            return f"{field} {rule[field]!r} is not a YYYY-MM-DD date"
    return None


# remediation_plan inside an accepted_findings rule: an approved, dated
# plan to fix a risk-accepted finding. With "- Conditional Pass: Allowed" in
# engagement-info.md, a finding at the Pass Criteria severity that carries a
# current plan is a condition of the pass instead of a blocker.
REMEDIATION_PLAN_FIELDS = ("target_date", "owner", "ticket", "steps", "interim_controls", "approved_by",
                           "approved_date")
REMEDIATION_PLAN_MAX_DAYS = 180


def _validate_remediation_plan(plan, rule):
    """Return a reason string if a rule's remediation_plan must not be
    used, or None. The rule itself has already been validated."""
    if not isinstance(plan, dict):
        return "it must be an object"
    missing = [f for f in REMEDIATION_PLAN_FIELDS if not str(plan.get(f) or "").strip()]
    if missing:
        return f"missing required field(s): {', '.join(missing)}"
    approved, target = _parse_iso_date(plan["approved_date"]), _parse_iso_date(plan["target_date"])
    if not approved:
        return f"approved_date {plan['approved_date']!r} is not a YYYY-MM-DD date"
    if not target:
        return f"target_date {plan['target_date']!r} is not a YYYY-MM-DD date"
    if target < approved:
        return f"target_date {plan['target_date']} is before its approved_date {plan['approved_date']}"
    if (target - approved).days > REMEDIATION_PLAN_MAX_DAYS:
        return (f"target_date {plan['target_date']} is {(target - approved).days} days after approval; the limit "
                f"is {REMEDIATION_PLAN_MAX_DAYS}")
    if target > _parse_iso_date(rule["review_by"]):
        return f"target_date {plan['target_date']} is after the acceptance's review_by {rule['review_by']}"
    return None


def _short_pattern(text, limit=80):
    """A resource pattern (or a message quoting one) cut to `limit`
    characters for a warning line; the full pattern is in the exceptions
    file."""
    text = str(text)
    return text if len(text) <= limit else f"{text[:limit]}… ({len(text)} characters)"


def _apply_accepted_findings(findings, exceptions, snap):
    """Downgrade "fail" findings matched by an accepted_findings rule to
    "accepted", in place. A "pass" is never touched. Expiry (review_by) is
    judged against the snapshot's collected_at, so a given snapshot +
    exceptions file always produces the same result. Returns a list of
    warning strings for invalid, expired, overly broad, and unmatched rules."""
    rules = (exceptions or {}).get("accepted_findings") or []
    warnings = []
    now = _reference_now(snap).date()
    usable = []
    for i, rule in enumerate(rules):
        label = f"accepted_findings[{i}] ({rule.get('check_id')} / {_short_pattern(rule.get('resource'))})"
        reason = _validate_accepted_finding_rule(rule)
        if reason:
            warnings.append(f"{label} not applied: {_short_pattern(reason, 300)}.")
            continue
        plan = rule.get("remediation_plan")
        if plan is not None:
            plan_reason = _validate_remediation_plan(plan, rule)
            if plan_reason:
                warnings.append(f"{label} remediation_plan not applied (the acceptance still is): {plan_reason}.")
                plan = None
        usable.append((label, {**rule, "remediation_plan": plan}, _parse_iso_date(rule["review_by"]),
                       f"accepted_findings[{i}]"))

    for label, rule, review_by, ref in usable:
        check_id, pattern = rule["check_id"], rule["resource"]
        resources = [f for f in findings if f["check_id"] == check_id]
        matched = [
            f for f in resources
            if re.search(pattern, str(f["resource"]))
            # The root row of the credential report is covered by the
            # root-management path, never by a generic rule.
            and not (check_id == "iam_credentials_unused_45d" and f["resource"] == "<root_account>")
        ]
        if not matched:
            warnings.append(f"{label} matched no findings; the resource may have been renamed or removed.")
            continue
        if len(resources) > 1 and len(matched) == len(resources):
            warnings.append(f"{label} matches every {check_id} resource ({len(matched)}); check it isn't broader than what was reviewed.")
        expired = review_by < now
        for f in matched:
            if f["status"] != "fail":
                continue
            if expired:
                f["evidence"] += (
                    f" Acceptance expired on {rule['review_by']} (approved by {rule['approved_by']} "
                    f"on {rule['approved_date']}); treated as an open finding until re-reviewed."
                )
                continue
            f["status"] = "accepted"
            # The rule is cited by its place in the exceptions file, not by
            # its pattern: a pattern listing hundreds of resources, repeated
            # on every finding it matches, buries the report.
            f["evidence"] += (
                f" Accepted: {rule['note']} (approved by {rule['approved_by']} on {rule['approved_date']}; "
                f"review by {rule['review_by']}; rule: exceptions file {ref})."
            )
            f["acceptance"] = {"kind": "risk_accepted", "rule": ref,
                               **{k: rule[k] for k in ("note", "approved_by", "approved_date", "review_by")}}
            plan = rule.get("remediation_plan")
            if plan:
                f["acceptance"]["remediation_plan"] = {k: plan[k] for k in REMEDIATION_PLAN_FIELDS}
                f["evidence"] += (
                    f" Remediation plan, due {plan['target_date']}: {plan['steps']} Owner {plan['owner']}; ticket "
                    f"{plan['ticket']}. Interim controls: {plan['interim_controls']} (plan approved by "
                    f"{plan['approved_by']} on {plan['approved_date']})."
                )
        if expired:
            warnings.append(f"{label} expired on {rule['review_by']}; matching findings left as fail.")
    return warnings


# Values the audit role can't read but an auditor can confirm from evidence
# collected in the account that owns the resource (an organization trail's
# bucket in the management account, for example). Each check maps to the
# snapshot entries it reads, the field naming the resource, and the field
# holding the value.
VERIFIED_VALUE_TARGETS = {
    "cloudtrail_bucket_access_logging": {
        "items": lambda snap: (snap.get("cloudtrail") or {}).get("trails") or [],
        "key": "s3_bucket_name",
        "field": "s3_bucket_access_logging_enabled",
    },
}
VERIFIED_VALUE_REQUIRED_FIELDS = ("check_id", "resource", "value", "verified_by", "verified_date", "evidence", "sha256", "note")
# Evidence further than this from the snapshot's collected_at describes a
# different point in time, so it isn't used.
VERIFIED_VALUE_MAX_AGE_DAYS = 30


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_verified_value(entry, snap, base_dir):
    """Return a reason string if a verified_values entry must not be used,
    or None if it's usable."""
    missing = [f for f in VERIFIED_VALUE_REQUIRED_FIELDS
               if entry.get(f) is None or (isinstance(entry.get(f), str) and not entry[f].strip())]
    if missing:
        return f"missing required field(s): {', '.join(missing)}"
    if entry["check_id"] not in VERIFIED_VALUE_TARGETS:
        return (f"{entry['check_id']} doesn't take verified values "
                f"(supported: {', '.join(VERIFIED_VALUE_TARGETS)})")
    if not isinstance(entry["value"], bool):
        return f"value {entry['value']!r} must be true or false"
    verified = _parse_iso_date(entry["verified_date"])
    if not verified:
        return f"verified_date {entry['verified_date']!r} is not a YYYY-MM-DD date"
    gap = abs((verified - _reference_now(snap).date()).days)
    if gap > VERIFIED_VALUE_MAX_AGE_DAYS:
        return (f"verified_date {entry['verified_date']} is {gap} days from the snapshot's collection "
                f"(limit {VERIFIED_VALUE_MAX_AGE_DAYS}); collect the evidence again")
    if base_dir is None:
        return "the evidence file can't be checked without the exceptions file's location"
    path = os.path.join(base_dir, entry["evidence"])
    if not os.path.isfile(path):
        return f"evidence file {entry['evidence']} not found next to the exceptions file"
    if _sha256(path) != str(entry["sha256"]).lower():
        return f"evidence file {entry['evidence']} doesn't match its sha256"
    return None


def _apply_verified_values(snap, exceptions, base_dir):
    """Fill values the collector left unknown from verified_values entries.
    A value the collector did read is never replaced. Returns (snapshot,
    applied, warnings): the snapshot is a copy when anything was filled in,
    and applied is {check_id: {resource: entry}}."""
    entries = (exceptions or {}).get("verified_values") or []
    warnings = []
    applied = {}
    out = snap
    for i, entry in enumerate(entries):
        label = f"verified_values[{i}] ({entry.get('check_id')} / {entry.get('resource')})"
        reason = _validate_verified_value(entry, snap, base_dir)
        if reason:
            warnings.append(f"{label} not applied: {reason}.")
            continue
        target = VERIFIED_VALUE_TARGETS[entry["check_id"]]
        idx = [n for n, item in enumerate(target["items"](snap)) if item.get(target["key"]) == entry["resource"]]
        if not idx:
            warnings.append(f"{label} matched nothing in the snapshot; the resource may have been renamed or removed.")
            continue
        collected = [target["items"](snap)[n].get(target["field"]) for n in idx]
        if any(v is not None for v in collected):
            note = ("it disagrees with the collected value; check the evidence"
                    if any(v is not None and v != entry["value"] for v in collected)
                    else "the collector read it, so it's no longer needed")
            warnings.append(f"{label} not applied: {note}.")
            continue
        if out is snap:
            out = copy.deepcopy(snap)
        for n in idx:
            target["items"](out)[n][target["field"]] = entry["value"]
        applied.setdefault(entry["check_id"], {})[entry["resource"]] = entry
    return out, applied, warnings


# ---------------------------------------------------------------------------
# Check functions. Each returns a list of {resource, status, evidence} dicts.
# status is "pass", "fail", or "accepted" (only ever set when --exceptions
# explicitly matches - see _root_centrally_managed / _match_accepted_admin_principal).
# An empty list (with no exception) is valid when there's genuinely nothing to
# evaluate (e.g. no S3 buckets at all).
# ---------------------------------------------------------------------------

def check_root_mfa_enabled(snap, exceptions=None):
    iam = snap.get("iam", {})
    if "root_mfa_enabled" not in iam:
        return None
    managed, note, contradiction = _root_centrally_managed(snap, exceptions)
    if managed:
        return [{
            "resource": "root",
            "status": "pass",
            "evidence": f"AccountMFAEnabled={iam.get('account_summary', {}).get('AccountMFAEnabled')} - "
                        f"root credentials are centrally managed, not self-managed with MFA. {note}",
        }]
    enabled = iam["root_mfa_enabled"]
    evidence = f"AccountMFAEnabled={iam.get('account_summary', {}).get('AccountMFAEnabled')}"
    if contradiction:
        evidence += f" {contradiction}"
    return [{
        "resource": "root",
        "status": "pass" if enabled else "fail",
        "evidence": evidence,
    }]


def check_root_hardware_mfa(snap, exceptions=None):
    iam = snap.get("iam", {})
    if "root_mfa_enabled" not in iam:
        return None
    managed, note, contradiction = _root_centrally_managed(snap, exceptions)
    if managed:
        return [{
            "resource": "root",
            "status": "pass",
            "evidence": f"Root credentials are centrally managed; no locally-held MFA device to assess. {note}",
        }]
    if not iam["root_mfa_enabled"]:
        evidence = "Root has no MFA device at all."
        if contradiction:
            evidence += f" {contradiction}"
        return [{"resource": "root", "status": "fail", "evidence": evidence}]
    has_virtual = iam.get("root_has_virtual_mfa")
    if has_virtual is None:
        return None
    evidence = "Root MFA device is virtual." if has_virtual else "Root MFA device is not virtual (hardware/FIDO assumed)."
    if contradiction:
        evidence += f" {contradiction}"
    return [{
        "resource": "root",
        "status": "fail" if has_virtual else "pass",
        "evidence": evidence,
    }]


def check_root_no_access_keys(snap, exceptions=None):
    iam = snap.get("iam", {})
    if "root_access_keys_present" not in iam:
        return None
    present = iam["root_access_keys_present"]
    managed, note, contradiction = _root_centrally_managed(snap, exceptions)
    evidence = f"AccountAccessKeysPresent={iam.get('account_summary', {}).get('AccountAccessKeysPresent')}"
    if managed:
        evidence += f" - root credentials are centrally managed. {note}"
    elif contradiction:
        evidence += f" {contradiction}"
    return [{"resource": "root", "status": "fail" if present else "pass", "evidence": evidence}]


def check_root_not_used_routinely(snap, exceptions=None):
    iam = snap.get("iam", {})
    rows = iam.get("credential_report")
    if rows is None:
        return None
    root_row = next((r for r in rows if r.get("user") == "<root_account>"), None)
    if root_row is None:
        return None

    managed, note, contradiction = _root_centrally_managed(snap, exceptions)
    if managed:
        return [{
            "resource": "root",
            "status": "pass",
            "evidence": f"Root credentials are centrally managed; root cannot sign in to be used routinely. {note}",
        }]

    window_days = (exceptions or {}).get("root_routine_use_window_days", 365)
    last_used_fields = ["password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date"]
    now = _reference_now(snap)
    recent = []
    stale = []
    break_glass = None
    for field in last_used_fields:
        val = root_row.get(field)
        if not val or val in ("N/A", "no_information", "not_supported"):
            continue
        try:
            last_used = datetime.fromisoformat(val.replace("Z", "+00:00"))
            age_days = (now - last_used).days
        except ValueError:
            continue
        if age_days <= window_days:
            recent.append(f"{field}={val} ({age_days}d ago)")
            if field == "password_last_used":
                break_glass = _break_glass_event(val, exceptions)
        else:
            stale.append(f"{field}={val} ({age_days}d ago)")

    status = "fail" if recent else "pass"
    acceptance = None
    if recent:
        evidence = f"Used within the {window_days}-day review window: {', '.join(recent)}."
        # A documented break-glass sign-in is the emergency use root is kept
        # for, not routine use. It covers only the sign-in it names: any
        # other recent activity (an access key) still fails the check.
        if break_glass and len(recent) == 1:
            status = "accepted"
            acceptance = {"kind": "documented_break_glass",
                          **{k: break_glass[k] for k in ("signed_in_at", "performed_by", "reason",
                                                         "approved_by", "approved_date", "evidence")},
                          "note": break_glass.get("note") or break_glass["reason"]}
            evidence += (
                f" Accepted: documented break-glass sign-in at {break_glass['signed_in_at']} by "
                f"{break_glass['performed_by']}: {break_glass['reason']} Approved by {break_glass['approved_by']} "
                f"on {break_glass['approved_date']} (evidence: {break_glass['evidence']}, SHA-256 "
                f"{break_glass['sha256']})." + (f" {break_glass['note']}" if break_glass.get("note") else "")
            )
        elif break_glass:
            evidence += (f" The sign-in at {break_glass['signed_in_at']} is a documented break-glass use, but "
                         "other root activity in the window isn't covered by it.")
    elif stale:
        evidence = f"Only activity older than the {window_days}-day review window: {', '.join(stale)}. Not treated as routine use."
    else:
        evidence = "No root login or access-key activity recorded in the credential report."
    if contradiction:
        evidence += f" {contradiction}"
    result = {"resource": "root", "status": status, "evidence": evidence}
    if acceptance:
        result["acceptance"] = acceptance
    return [result]


def check_account_security_contact_registered(snap):
    contacts = snap.get("account_contacts")
    if contacts is None:
        return None
    sec = contacts.get("security_contact")
    return [{
        "resource": "account",
        "status": "pass" if sec else "fail",
        "evidence": "Security alternate contact is set." if sec else "No Security alternate contact registered.",
    }]


def check_iam_password_policy_length(snap):
    iam = snap.get("iam", {})
    if "password_policy" not in iam:
        return None
    policy = iam["password_policy"]
    if policy is None:
        return [{"resource": "account", "status": "fail", "evidence": "No account password policy is set."}]
    length = policy.get("MinimumPasswordLength", 0)
    return [{"resource": "account", "status": "pass" if length >= 14 else "fail", "evidence": f"MinimumPasswordLength={length}"}]


def check_iam_password_policy_reuse(snap):
    iam = snap.get("iam", {})
    if "password_policy" not in iam:
        return None
    policy = iam["password_policy"]
    if policy is None:
        return [{"resource": "account", "status": "fail", "evidence": "No account password policy is set."}]
    reuse = policy.get("PasswordReusePrevention", 0)
    return [{"resource": "account", "status": "pass" if reuse and reuse >= 24 else "fail", "evidence": f"PasswordReusePrevention={reuse}"}]


def check_iam_user_mfa_console_access(snap):
    iam = snap.get("iam", {})
    rows = iam.get("credential_report")
    if rows is None:
        return None
    results = []
    for row in rows:
        user = row.get("user")
        if user == "<root_account>":
            continue
        if str(row.get("password_enabled", "false")).lower() != "true":
            continue
        mfa_active = str(row.get("mfa_active", "false")).lower() == "true"
        results.append({
            "resource": user,
            "status": "pass" if mfa_active else "fail",
            "evidence": f"password_enabled=true, mfa_active={row.get('mfa_active')}",
        })
    return results


def check_iam_credentials_unused_45d(snap, exceptions=None):
    iam = snap.get("iam", {})
    rows = iam.get("credential_report")
    if rows is None:
        return None
    managed, note, contradiction = _root_centrally_managed(snap, exceptions)
    results = []
    now = _reference_now(snap)
    for row in rows:
        user = row.get("user")
        if user == "<root_account>" and managed:
            results.append({
                "resource": user,
                "status": "pass",
                "evidence": f"Root credentials are centrally managed; root cannot sign in to accrue activity. {note}",
            })
            continue
        stale_fields = []
        for field in ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date"):
            val = row.get(field)
            if not val or val in ("N/A", "no_information", "not_supported"):
                continue
            try:
                last_used = datetime.fromisoformat(val.replace("Z", "+00:00"))
                age_days = (now - last_used).days
                if age_days > 45:
                    stale_fields.append(f"{field}={val} ({age_days}d)")
            except ValueError:
                continue
        evidence = "; ".join(stale_fields) if stale_fields else "All active credentials used within 45 days."
        if user == "<root_account>" and contradiction:
            evidence += f" {contradiction}"
        results.append({
            "resource": user,
            "status": "fail" if stale_fields else "pass",
            "evidence": evidence,
        })
    return results


def check_iam_access_key_rotation_90d(snap):
    iam = snap.get("iam", {})
    rows = iam.get("credential_report")
    if rows is None:
        return None
    results = []
    now = _reference_now(snap)
    for row in rows:
        user = row.get("user")
        old_keys = []
        for num in ("1", "2"):
            active = str(row.get(f"access_key_{num}_active", "false")).lower() == "true"
            rotated = row.get(f"access_key_{num}_last_rotated")
            if not active or not rotated or rotated in ("N/A", "not_supported"):
                continue
            try:
                last_rotated = datetime.fromisoformat(rotated.replace("Z", "+00:00"))
                age_days = (now - last_rotated).days
                if age_days > 90:
                    old_keys.append(f"key{num} rotated {age_days}d ago")
            except ValueError:
                continue
        results.append({
            "resource": user,
            "status": "fail" if old_keys else "pass",
            "evidence": "; ".join(old_keys) if old_keys else "All active access keys rotated within 90 days.",
        })
    return results


def check_iam_permissions_via_group_only(snap):
    iam = snap.get("iam", {})
    users = iam.get("users")
    if users is None:
        return None
    return [{
        "resource": u["user_name"],
        "status": "fail" if u.get("has_direct_attachment") else "pass",
        "evidence": f"attached_managed_policies={u.get('attached_managed_policies')}, inline_policy_names={u.get('inline_policy_names')}",
    } for u in users]


def check_iam_no_full_admin_policy(snap, exceptions=None):
    """Flag every admin-wildcard (Action:* + Resource:*) policy attachment.

    A policy is the resource for any snapshot collected before
    collect_aws_data.py started recording who a policy is attached to
    (attached_role_names/attached_user_names/attached_group_names) - that's
    the pre-existing, conservative per-policy behavior, kept as a fallback so
    older snapshots still evaluate the same way they always did.

    Once attachment data is present, each attached role/user is its own
    finding (naming who actually holds the policy, not just that the policy
    exists), and is matched against --exceptions' accepted_admin_principals:
    a match downgrades "fail" to "accepted" - still enumerated with full
    evidence, never silently dropped - for principals like a named
    OrganizationAccountAccessRole or a documented break-glass role where
    full-admin access is a deliberate, reviewed decision rather than an
    oversight.

    Inline policies (iam.inline_policies, recorded by collectors from this
    version on) are evaluated the same way: each inline admin-wildcard grant
    is a finding on the principal that holds it, matched against
    accepted_admin_principals by principal name or ARN. An inline policy the
    collector couldn't read is a finding too, since it can't be shown to be
    safe. Snapshots without inline_policies evaluate as before.
    """
    iam = snap.get("iam", {})
    policies = iam.get("policies")
    if policies is None:
        return None

    results = []
    for p in policies:
        if not p.get("is_admin_wildcard"):
            results.append({
                "resource": p["policy_name"],
                "status": "pass",
                "evidence": f"arn={p['arn']}, is_admin_wildcard=False",
            })
            continue

        has_attachment_data = any(
            k in p for k in ("attached_role_names", "attached_user_names", "attached_group_names")
        )
        if not has_attachment_data:
            # Pre-upgrade snapshot: no record of who holds this policy.
            results.append({
                "resource": p["policy_name"],
                "status": "fail",
                "evidence": f"arn={p['arn']}, is_admin_wildcard=True",
            })
            continue

        principals = (
            [("role", n) for n in p.get("attached_role_names", [])]
            + [("user", n) for n in p.get("attached_user_names", [])]
            + [("group", n) for n in p.get("attached_group_names", [])]
        )
        if not principals:
            # Admin-wildcard policy exists but is attached to nothing we could
            # enumerate (e.g. attached only to a group we didn't resolve, or
            # list_entities_for_policy failed) - still worth a finding on the
            # policy itself so it isn't silently dropped.
            results.append({
                "resource": p["policy_name"],
                "status": "fail",
                "evidence": f"arn={p['arn']}, is_admin_wildcard=True, no attached principals could be enumerated",
            })
            continue

        for kind, name in principals:
            accepted = _match_accepted_admin_principal(name, p["arn"], exceptions)
            resource = f"{p['policy_name']} → {kind}:{name}"
            if accepted:
                results.append({
                    "resource": resource,
                    "status": "accepted",
                    "evidence": f"arn={p['arn']}. Accepted: {accepted.get('note', 'matches an accepted_admin_principals rule')} "
                                f"(pattern: {accepted.get('pattern')}).",
                    "acceptance": _admin_acceptance(accepted),
                })
            else:
                results.append({
                    "resource": resource,
                    "status": "fail",
                    "evidence": f"arn={p['arn']}, is_admin_wildcard=True, attached directly to {kind} '{name}'.",
                })

    for ip in iam.get("inline_policies") or []:
        if ip.get("is_admin_wildcard") is False:
            continue
        kind, name, arn = ip["principal_type"], ip["principal_name"], ip.get("principal_arn")
        resource = f"{ip['policy_name']} (inline) → {kind}:{name}"
        if ip.get("is_admin_wildcard") is None:
            results.append({
                "resource": resource,
                "status": "fail",
                "evidence": f"principal={arn}. The collector could not read this inline policy, so it can't be shown not to grant full admin.",
            })
            continue
        accepted = _match_accepted_admin_principal(name, arn, exceptions)
        if accepted:
            results.append({
                "resource": resource,
                "status": "accepted",
                "evidence": f"principal={arn}, inline policy grants Action:*/Resource:*. Accepted: "
                            f"{accepted.get('note', 'matches an accepted_admin_principals rule')} (pattern: {accepted.get('pattern')}).",
                "acceptance": _admin_acceptance(accepted),
            })
        else:
            results.append({
                "resource": resource,
                "status": "fail",
                "evidence": f"principal={arn}, inline policy '{ip['policy_name']}' grants Action:*/Resource:* to {kind} '{name}'.",
            })
    return results


def check_iam_support_role_exists(snap):
    iam = snap.get("iam", {})
    if "support_role_exists" not in iam:
        return None
    exists = iam["support_role_exists"]
    return [{"resource": "account", "status": "pass" if exists else "fail", "evidence": f"support_role_exists={exists}"}]


def _readable(buckets, field):
    """The buckets whose `field` was read. One the collector couldn't read
    (listed in its "unreadable") is left out rather than passed or failed;
    the failed call is in collection_errors, which marks the check
    incomplete."""
    return [b for b in buckets if field not in (b.get("unreadable") or [])]


def check_s3_block_public_access(snap):
    """CIS 3.1.4 requires all four Block Public Access flags at both the
    account and the bucket level, so a bucket missing them still fails. But
    when the account-level setting has all four on, it overrides bucket
    settings and the bucket can't be made public; the bucket-level gap is
    then defense in depth, not exposure, and is reported as Low (a per-result
    severity) instead of the check's Critical."""
    flags = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    s3 = snap.get("s3", {})
    results = []
    account_pab = s3.get("account_public_access_block")
    account_blocks_all = account_pab is not None and all(account_pab.get(f) for f in flags)
    if account_pab is not None:
        results.append({"resource": "account", "status": "pass" if account_blocks_all else "fail", "evidence": str(account_pab)})
    covered = (
        " Account-level Block Public Access has all four settings on and overrides bucket settings, "
        "so this bucket can't be made public; the missing bucket-level setting is defense in depth, "
        "rated Low rather than Critical."
    )
    buckets = s3.get("buckets")
    if buckets is not None:
        for b in _readable(buckets, "public_access_block"):
            pab = b.get("public_access_block")
            if pab is not None and all(pab.get(f) for f in flags):
                results.append({"resource": b["name"], "status": "pass", "evidence": str(pab)})
                continue
            result = {
                "resource": b["name"],
                "status": "fail",
                "evidence": "No bucket-level Block Public Access configuration." if pab is None else str(pab),
            }
            if account_blocks_all:
                result["severity"] = "Low"
                result["evidence"] += covered
            results.append(result)
    return results or None


def check_s3_bucket_https_only(snap):
    buckets = snap.get("s3", {}).get("buckets")
    if buckets is None:
        return None
    return [{
        "resource": b["name"],
        "status": "pass" if b.get("has_https_only_deny") else "fail",
        "evidence": f"has_https_only_deny={b.get('has_https_only_deny')}",
    } for b in _readable(buckets, "has_https_only_deny")]


def check_s3_bucket_mfa_delete(snap):
    buckets = snap.get("s3", {}).get("buckets")
    if buckets is None:
        return None
    return [{
        "resource": b["name"],
        "status": "pass" if b.get("mfa_delete") == "Enabled" else "fail",
        "evidence": f"versioning_status={b.get('versioning_status')}, mfa_delete={b.get('mfa_delete')}",
    } for b in _readable(buckets, "mfa_delete")]


def check_s3_bucket_logging_enabled(snap):
    """A bucket that receives server access logs from other buckets in the
    account, and doesn't log itself, passes as a log target. Logging a target
    to itself is recursive (each delivery generates more log records), which
    AWS advises against, and logging it to another bucket only moves the
    finding to that bucket, so the last bucket in any logging chain would
    otherwise always fail. The status comes from the collected logging
    configuration, not from a claim in the exceptions file, and the evidence
    names the source buckets so a reviewer can see what makes it a target.
    A snapshot from before the collector recorded logging_target_bucket has
    no targets to recognize and is evaluated as before."""
    buckets = snap.get("s3", {}).get("buckets")
    if buckets is None:
        return None
    readable = _readable(buckets, "logging_enabled")
    names = {b["name"] for b in buckets}
    sources = {}
    for b in readable:
        target = b.get("logging_target_bucket")
        if b.get("logging_enabled") and target and target != b["name"] and target in names:
            sources.setdefault(target, []).append(b["name"])
    results = []
    for b in readable:
        if b.get("logging_enabled"):
            evidence = "logging_enabled=True"
            if b.get("logging_target_bucket"):
                evidence += f", target={b['logging_target_bucket']}"
            results.append({"resource": b["name"], "status": "pass", "evidence": evidence})
        elif b["name"] in sources:
            src = sorted(sources[b["name"]])
            shown = ", ".join(src[:5]) + (f" and {len(src) - 5} more" if len(src) > 5 else "")
            results.append({
                "resource": b["name"],
                "status": "pass",
                "evidence": (f"logging_enabled=False; server access log target for {len(src)} bucket(s) "
                             f"({shown}). A log target isn't required to log itself: doing so is recursive."),
            })
        else:
            results.append({"resource": b["name"], "status": "fail", "evidence": "logging_enabled=False"})
    return results


def check_cloudtrail_multi_region_enabled(snap):
    trails = snap.get("cloudtrail", {}).get("trails")
    if trails is None:
        return None
    matching = [t for t in trails if t.get("is_multi_region_trail") and t.get("is_logging")]
    status = "pass" if matching else "fail"
    evidence = f"{len(matching)} multi-region trail(s) actively logging out of {len(trails)} total trail(s)."
    return [{"resource": "account", "status": status, "evidence": evidence}]


def check_cloudtrail_log_file_validation(snap):
    trails = snap.get("cloudtrail", {}).get("trails")
    if trails is None:
        return None
    return [{
        "resource": t.get("name"),
        "status": "pass" if t.get("log_file_validation_enabled") else "fail",
        "evidence": f"log_file_validation_enabled={t.get('log_file_validation_enabled')}",
    } for t in trails]


def check_cloudtrail_bucket_access_logging(snap):
    trails = snap.get("cloudtrail", {}).get("trails")
    if trails is None:
        return None
    results = []
    for t in trails:
        val = t.get("s3_bucket_access_logging_enabled")
        if val is None:
            continue
        results.append({
            "resource": t.get("s3_bucket_name") or t.get("name"),
            "status": "pass" if val else "fail",
            "evidence": f"s3_bucket_access_logging_enabled={val}",
        })
    # Not "or None": a trail whose bucket couldn't be read is a collection
    # error (marking this check incomplete), not missing data.
    return results


def check_cloudtrail_kms_encryption(snap):
    trails = snap.get("cloudtrail", {}).get("trails")
    if trails is None:
        return None
    return [{
        "resource": t.get("name"),
        "status": "pass" if t.get("kms_key_id") else "fail",
        "evidence": f"kms_key_id={t.get('kms_key_id')}",
    } for t in trails]


def check_vpc_flow_logs_enabled(snap):
    ec2 = snap.get("ec2", {})
    vpcs = ec2.get("vpcs")
    flow_logs = ec2.get("flow_logs")
    if vpcs is None or flow_logs is None:
        return None
    logged_resource_ids = {fl.get("resource_id") for fl in flow_logs if fl.get("flow_log_status") == "ACTIVE"}
    return [{
        "resource": f"{v['vpc_id']} ({v['region']})",
        "status": "pass" if v["vpc_id"] in logged_resource_ids else "fail",
        "evidence": f"active_flow_log_present={v['vpc_id'] in logged_resource_ids}",
    } for v in vpcs]


def check_sg_no_open_admin_ports_ipv4(snap):
    sgs = snap.get("ec2", {}).get("security_groups")
    if sgs is None:
        return None
    flagged = _sg_open_to_admin_ports(sgs, "ipv4", "0.0.0.0/0")
    flagged_ids = {gid for gid, _ in flagged}
    return [{
        "resource": sg["group_id"],
        "status": "fail" if sg["group_id"] in flagged_ids else "pass",
        "evidence": "Open to 0.0.0.0/0 on an admin port (22/3389)." if sg["group_id"] in flagged_ids else "No 0.0.0.0/0 ingress on admin ports.",
    } for sg in sgs]


def check_sg_no_open_admin_ports_ipv6(snap):
    sgs = snap.get("ec2", {}).get("security_groups")
    if sgs is None:
        return None
    flagged = _sg_open_to_admin_ports(sgs, "ipv6", "::/0")
    flagged_ids = {gid for gid, _ in flagged}
    return [{
        "resource": sg["group_id"],
        "status": "fail" if sg["group_id"] in flagged_ids else "pass",
        "evidence": "Open to ::/0 on an admin port (22/3389)." if sg["group_id"] in flagged_ids else "No ::/0 ingress on admin ports.",
    } for sg in sgs]


def check_sg_default_restricts_traffic(snap):
    sgs = snap.get("ec2", {}).get("security_groups")
    if sgs is None:
        return None
    results = []
    for sg in sgs:
        if sg.get("group_name") != "default":
            continue
        restricted = not sg.get("ip_permissions") and not sg.get("ip_permissions_egress")
        results.append({
            "resource": f"{sg['group_id']} ({sg.get('vpc_id')})",
            "status": "pass" if restricted else "fail",
            "evidence": f"ingress_rules={len(sg.get('ip_permissions', []))}, egress_rules={len(sg.get('ip_permissions_egress', []))}",
        })
    # NOT "or None": an account with security_groups data present but zero
    # VPCs (e.g. every default VPC has been deleted) genuinely has zero
    # default security groups to evaluate - that's "evaluated, no applicable
    # resources," the same as every other check's empty-list convention, not
    # "skipped for missing data." Collapsing to None here previously misfiled
    # that case as a data gap in the report's Scope & Methodology appendix.
    return results


def check_ec2_imdsv2_required(snap):
    instances = snap.get("ec2", {}).get("instances")
    if instances is None:
        return None
    running = [i for i in instances if i.get("state") == "running"]
    return [{
        "resource": i["instance_id"],
        "status": "pass" if i.get("http_tokens") == "required" else "fail",
        "evidence": f"http_tokens={i.get('http_tokens')}",
    } for i in running]


def check_default_vpc_exists(snap):
    vpcs = snap.get("ec2", {}).get("vpcs")
    if vpcs is None:
        return None
    # Each entry here is a VPC that actually exists in the account today. A
    # region whose default VPC was already deleted simply has no entry for
    # it - that's the passing state, not something to report "skipped" or
    # synthesize a pass for; nothing to check means nothing to flag.
    return [{
        "resource": f"{v['vpc_id']} ({v['region']})",
        "status": "fail" if v.get("is_default") else "pass",
        "evidence": (
            f"is_default={v.get('is_default', False)}; "
            + ("this is the AWS auto-created default VPC for this region."
               if v.get("is_default")
               else "a custom (non-default) VPC.")
        ),
    } for v in vpcs]


# ---------------------------------------------------------------------------
# Detection & Monitoring. Each regional section lists one entry per region
# whose calls succeeded; a region whose call failed is absent (and in
# collection_errors, which marks the check incomplete), never passed.
# ---------------------------------------------------------------------------

def _regions(snap, section):
    data = snap.get(section)
    if data is None:
        return None
    return data.get("regions") or []


def check_guardduty_enabled(snap):
    regions = _regions(snap, "guardduty")
    if regions is None:
        return None
    results = []
    for r in regions:
        statuses = [d.get("status") for d in r.get("detectors", [])]
        results.append({
            "resource": r["region"],
            "status": "pass" if "ENABLED" in statuses else "fail",
            "evidence": f"detector statuses={statuses}" if statuses else "No GuardDuty detector in this region.",
        })
    return results


def check_securityhub_enabled(snap):
    regions = _regions(snap, "securityhub")
    if regions is None:
        return None
    results = []
    for r in regions:
        if not r.get("enabled"):
            results.append({"resource": r["region"], "status": "fail",
                            "evidence": "Security Hub is not enabled in this region."})
            continue
        standards = [f"{(s.get('arn') or '').split('/', 1)[-1]} ({s.get('status')})" for s in r.get("standards", [])]
        results.append({"resource": r["region"], "status": "pass",
                        "evidence": f"Enabled; standards: {', '.join(standards) or 'none'}."})
    return results


def check_inspector_enabled(snap):
    regions = _regions(snap, "inspector")
    if regions is None:
        return None
    results = []
    for r in regions:
        states = {t: r.get(t) for t in ("ec2", "ecr", "lambda")}
        off = [t for t, s in states.items() if s != "ENABLED"]
        results.append({
            "resource": r["region"],
            "status": "fail" if off else "pass",
            "evidence": ", ".join(f"{t}={s}" for t, s in states.items())
                        + (f"; not scanning: {', '.join(off)}." if off else "."),
        })
    return results


def check_access_analyzer_enabled(snap):
    regions = _regions(snap, "access_analyzer")
    if regions is None:
        return None
    results = []
    for r in regions:
        active = [a for a in r.get("analyzers", [])
                  if a.get("type") in ("ACCOUNT", "ORGANIZATION") and a.get("status") == "ACTIVE"]
        results.append({
            "resource": r["region"],
            "status": "pass" if active else "fail",
            "evidence": (f"Active external-access analyzer(s): {', '.join(a['name'] + ' (' + a['type'] + ')' for a in active)}."
                         if active else
                         f"No active ACCOUNT or ORGANIZATION analyzer in this region "
                         f"({len(r.get('analyzers', []))} analyzer(s) of other types or states)."),
        })
    return results


def check_config_recorder_enabled(snap):
    regions = _regions(snap, "config")
    if regions is None:
        return None
    results = []
    for r in regions:
        recorders = r.get("recorders", [])
        good = [x for x in recorders if x.get("recording") and x.get("all_supported")]
        if good:
            status, evidence = "pass", (f"Recorder {good[0]['name']} is recording all supported types "
                                        f"(include_global_resource_types={good[0].get('include_global_resource_types')}, "
                                        f"last_status={good[0].get('last_status')}).")
        elif recorders:
            x = recorders[0]
            status, evidence = "fail", (f"Recorder {x.get('name')}: recording={x.get('recording')}, "
                                        f"all_supported={x.get('all_supported')}, "
                                        f"recording_strategy={x.get('recording_strategy')}.")
        else:
            status, evidence = "fail", "No configuration recorder in this region."
        results.append({"resource": r["region"], "status": status, "evidence": evidence})
    return results


LOG_RETENTION_MIN_DAYS = 365


def check_cloudwatch_log_group_retention(snap):
    groups = (snap.get("logs") or {}).get("log_groups") if "logs" in snap else None
    if groups is None:
        return None
    results = []
    for g in groups:
        days = g.get("retention_in_days")
        ok = days is None or days >= LOG_RETENTION_MIN_DAYS
        results.append({
            "resource": f"{g['name']} ({g['region']})",
            "status": "pass" if ok else "fail",
            "evidence": "retention=never expire" if days is None else f"retention_in_days={days}",
        })
    return results


# ---------------------------------------------------------------------------
# Databases
# ---------------------------------------------------------------------------

def _rds_databases(rds):
    """Standalone instances plus clusters. An instance in a cluster (Aurora,
    Multi-AZ DB cluster) takes its storage, backup and deletion settings from
    the cluster, so the cluster is evaluated instead of each member."""
    out = [("instance", i) for i in rds.get("instances", []) if not i.get("cluster_id")]
    out += [("cluster", c) for c in rds.get("clusters", [])]
    return out


def check_rds_instance_not_public(snap):
    rds = snap.get("rds")
    if rds is None:
        return None
    return [{
        "resource": f"{i['id']} ({i['region']})",
        "status": "fail" if i.get("publicly_accessible") else "pass",
        "evidence": f"engine={i.get('engine')}, publicly_accessible={i.get('publicly_accessible')}",
    } for i in rds.get("instances", [])]


def check_rds_storage_encrypted(snap):
    rds = snap.get("rds")
    if rds is None:
        return None
    return [{
        "resource": f"{kind}:{d['id']} ({d['region']})",
        "status": "pass" if d.get("storage_encrypted") else "fail",
        "evidence": f"engine={d.get('engine')}, storage_encrypted={d.get('storage_encrypted')}",
    } for kind, d in _rds_databases(rds)]


RDS_MIN_BACKUP_DAYS = 7


def check_rds_backup_retention_7d(snap):
    rds = snap.get("rds")
    if rds is None:
        return None
    return [{
        "resource": f"{kind}:{d['id']} ({d['region']})",
        "status": "pass" if (d.get("backup_retention_period") or 0) >= RDS_MIN_BACKUP_DAYS else "fail",
        "evidence": f"backup_retention_period={d.get('backup_retention_period')} days"
                    + (" (automated backups off)" if not d.get("backup_retention_period") else ""),
    } for kind, d in _rds_databases(rds)]


def check_rds_deletion_protection(snap):
    rds = snap.get("rds")
    if rds is None:
        return None
    return [{
        "resource": f"{kind}:{d['id']} ({d['region']})",
        "status": "pass" if d.get("deletion_protection") else "fail",
        "evidence": f"deletion_protection={d.get('deletion_protection')}",
    } for kind, d in _rds_databases(rds)]


def check_rds_snapshot_not_public(snap):
    rds = snap.get("rds")
    if rds is None:
        return None
    return [{
        "resource": f"{s['kind']}-snapshot:{s['id']} ({s['region']})",
        "status": "fail" if s.get("public") else "pass",
        "evidence": f"restore attribute includes 'all'={s.get('public')}, encrypted={s.get('encrypted')}",
    } for s in _readable(rds.get("snapshots", []), "public")]


def check_dynamodb_pitr_enabled(snap):
    tables = (snap.get("dynamodb") or {}).get("tables") if "dynamodb" in snap else None
    if tables is None:
        return None
    return [{
        "resource": f"{t['name']} ({t['region']})",
        "status": "pass" if t.get("pitr_status") == "ENABLED" else "fail",
        "evidence": f"point_in_time_recovery={t.get('pitr_status')}",
    } for t in _readable(tables, "pitr_status")]


def _elasticache_all(ec):
    return ([("replication-group", g) for g in ec.get("replication_groups", [])]
            + [("cluster", c) for c in ec.get("clusters", [])])


def check_elasticache_encryption_at_rest(snap):
    ec = snap.get("elasticache")
    if ec is None:
        return None
    results = []
    for kind, c in _elasticache_all(ec):
        evidence = f"engine={c.get('engine')}, at_rest_encryption={c.get('at_rest_encryption')}"
        if not c.get("at_rest_encryption") and c.get("engine") == "memcached":
            evidence += " (self-designed Memcached clusters don't support at-rest encryption; ElastiCache Serverless does)"
        results.append({"resource": f"{kind}:{c['id']} ({c['region']})",
                        "status": "pass" if c.get("at_rest_encryption") else "fail", "evidence": evidence})
    return results


def check_elasticache_encryption_in_transit(snap):
    ec = snap.get("elasticache")
    if ec is None:
        return None
    results = []
    for kind, c in _elasticache_all(ec):
        mode = c.get("transit_encryption_mode")
        # "preferred" accepts plaintext connections too: a migration state, not the goal.
        ok = c.get("transit_encryption") and mode in (None, "required")
        results.append({
            "resource": f"{kind}:{c['id']} ({c['region']})",
            "status": "pass" if ok else "fail",
            "evidence": f"transit_encryption={c.get('transit_encryption')}, mode={mode}, auth_token_enabled={c.get('auth_token_enabled')}",
        })
    return results


# ---------------------------------------------------------------------------
# Encryption & Secrets
# ---------------------------------------------------------------------------

def _kms_label(k):
    alias = next(iter(k.get("aliases") or []), None)
    return f"{alias or k['key_id']} ({k['region']})"


def check_kms_cmk_rotation_enabled(snap):
    keys = (snap.get("kms") or {}).get("keys") if "kms" in snap else None
    if keys is None:
        return None
    return [{
        "resource": _kms_label(k),
        "status": "pass" if k.get("rotation_enabled") else "fail",
        "evidence": f"key_id={k['key_id']}, rotation_enabled={k.get('rotation_enabled')}"
                    + (f", rotation_period_days={k['rotation_period_days']}" if k.get("rotation_period_days") else ""),
    } for k in _readable(keys, "rotation_enabled") if k.get("rotation_supported")]


def check_secrets_rotation_enabled(snap, exceptions=None):
    """Secrets owned by another service (an RDS-managed master password, an
    EventBridge connection) are rotated, or not, by that service, so they're
    left out rather than failed for something the customer can't set.

    A secret without automatic rotation passes on documented manual rotation
    when --exceptions has a valid manual_rotation block, which names the
    organization's Information Security Policy (see
    _validate_manual_rotation). It must then have changed within its
    rotation period: the period a manual_rotation rule gives for it, else
    the policy's period for access keys if it looks like one (90 days unless
    the policy says otherwise), else the policy's period for secrets (365
    days, annual, unless it says otherwise). The evidence is last_changed,
    which the collector reads; the policy only sets the period."""
    secrets = (snap.get("secretsmanager") or {}).get("secrets") if "secretsmanager" in snap else None
    if secrets is None:
        return None
    manual = (exceptions or {}).get("manual_rotation")
    now = _reference_now(snap)
    results = []
    for s in secrets:
        if s.get("owning_service"):
            continue
        resource = f"{s['name']} ({s['region']})"
        evidence = (f"rotation_enabled={s.get('rotation_enabled')}, last_rotated={s.get('last_rotated')}, "
                    f"last_changed={s.get('last_changed')}")
        status = "pass" if s.get("rotation_enabled") else "fail"
        if status == "fail" and manual:
            max_age, source = _manual_rotation_period(s, resource, manual)
            changed = _parse_timestamp(s.get("last_changed"))
            if changed is None:
                evidence += (f". Manual rotation every {max_age} days ({source}) can't be shown: no "
                             "last_changed date was collected.")
            else:
                age = (now - changed).days
                if age <= max_age:
                    status = "pass"
                    evidence += (f". Rotated manually: last changed {age} days before collection, within the "
                                 f"{max_age}-day period ({source}).")
                else:
                    evidence += (f". Manual rotation overdue: last changed {age} days before collection, past "
                                 f"the {max_age}-day period ({source}).")
        results.append({"resource": resource, "status": status, "evidence": evidence})
    return results


def check_resource_policy_no_public_principal(snap):
    sources = (
        ("kms", "keys", lambda k: f"kms:{_kms_label(k)}"),
        ("secretsmanager", "secrets", lambda s: f"secret:{s['name']} ({s['region']})"),
        ("ecr", "repositories", lambda r: f"ecr:{r['name']} ({r['region']})"),
        ("sns", "topics", lambda t: f"sns:{t['name']} ({t['region']})"),
    )
    if not any(section in snap for section, _, _ in sources):
        return None
    results = []
    for section, key, label in sources:
        for item in _readable((snap.get(section) or {}).get(key) or [], "public_policy"):
            if item.get("public_policy") is None:
                continue
            results.append({
                "resource": label(item),
                "status": "fail" if item["public_policy"] else "pass",
                "evidence": ("Policy has an Allow statement for Principal \"*\" with no condition limiting it "
                             "to specific accounts, organizations, sources or networks."
                             if item["public_policy"] else "No unrestricted Principal \"*\" Allow statement."),
            })
    return results


def check_ebs_default_encryption(snap):
    regions = _regions(snap, "ebs")
    if regions is None:
        return None
    return [{
        "resource": r["region"],
        "status": "pass" if r.get("encryption_by_default") else "fail",
        "evidence": f"ebs_encryption_by_default={r.get('encryption_by_default')}",
    } for r in _readable(regions, "encryption_by_default")]


def check_ebs_volume_encrypted(snap):
    vols = (snap.get("ebs") or {}).get("volumes") if "ebs" in snap else None
    if vols is None:
        return None
    return [{
        "resource": f"{v['volume_id']} ({v['region']})",
        "status": "pass" if v.get("encrypted") else "fail",
        "evidence": f"encrypted={v.get('encrypted')}, state={v.get('state')}, attached_to={v.get('attached_to') or 'none'}",
    } for v in vols]


def check_ebs_snapshot_not_public(snap):
    regions = _regions(snap, "ebs")
    if regions is None:
        return None
    results = []
    for r in _readable(regions, "public_snapshot_ids"):
        bpa = r.get("snapshot_block_public_access")
        public = r.get("public_snapshot_ids") or []
        for sid in public:
            results.append({"resource": f"{sid} ({r['region']})", "status": "fail",
                            "evidence": f"Restorable by all AWS accounts; snapshot_block_public_access={bpa}."})
        if not public:
            results.append({"resource": r["region"], "status": "pass",
                            "evidence": f"No publicly restorable snapshots; snapshot_block_public_access={bpa}."})
    return results


# ---------------------------------------------------------------------------
# Containers
# ---------------------------------------------------------------------------

def _ecr_rule_covers(registry, repo_name):
    """The registry scanning rule (enhanced or basic) whose wildcard filter
    matches this repository, or None."""
    for rule in (registry or {}).get("rules", []):
        if rule.get("scan_frequency") not in ("SCAN_ON_PUSH", "CONTINUOUS_SCAN"):
            continue
        if any(fnmatch.fnmatchcase(repo_name, f) for f in rule.get("filters", []) if f):
            return rule
    return None


def check_ecr_image_scanning(snap):
    ecr = snap.get("ecr")
    if ecr is None:
        return None
    registries = {r["region"]: r for r in ecr.get("registries", [])}
    results = []
    for repo in ecr.get("repositories", []):
        reg = registries.get(repo["region"])
        rule = _ecr_rule_covers(reg, repo["name"])
        if rule:
            evidence = f"Registry {reg.get('scan_type')} scanning rule {rule['scan_frequency']} matches (filters={rule['filters']})."
        elif repo.get("scan_on_push"):
            evidence = "Repository scan_on_push=true (basic scanning)."
        else:
            evidence = f"No registry scanning rule matches and scan_on_push=false (registry scan_type={(reg or {}).get('scan_type')})."
        results.append({"resource": f"{repo['name']} ({repo['region']})",
                         "status": "pass" if rule or repo.get("scan_on_push") else "fail", "evidence": evidence})
    return results


def check_ecr_tag_immutability(snap):
    ecr = snap.get("ecr")
    if ecr is None:
        return None
    return [{
        "resource": f"{r['name']} ({r['region']})",
        "status": "pass" if (r.get("tag_mutability") or "").startswith("IMMUTABLE") else "fail",
        "evidence": f"image_tag_mutability={r.get('tag_mutability')}",
    } for r in ecr.get("repositories", [])]


# ---------------------------------------------------------------------------
# Operating regions. engagement-info.md may declare the regions the client
# operates in. Region-level controls (the detection services, EBS
# encryption by default) and the AWS-created defaults (default VPC and its
# security group) failing OUTSIDE them become Informational advisories rather
# than full findings - or pass, when an attested region-deny SCP covers the
# region and nothing was found there. Every resource-level check runs
# everywhere at full severity, and resources_outside_operating_regions
# reports anything a person created outside them. With no regions declared,
# every collected region is treated as operating, as before.
# ---------------------------------------------------------------------------

REGION_RE = re.compile(r"^[a-z]{2,4}(?:-[a-z]+)+-\d+$")
_TRAILING_REGION_RE = re.compile(r"\(([a-z]{2,4}(?:-[a-z]+)+-\d+)\)$")

# Controls set once per region. Off in a region the client doesn't use is an
# advisory: an attacker can still use that region unseen.
REGION_LEVEL_CHECKS = {
    "guardduty_enabled", "securityhub_enabled", "inspector_enabled",
    "access_analyzer_enabled", "config_recorder_enabled", "ebs_default_encryption",
}
# Checks whose failure is advisory outside the operating regions only when
# the resource is one AWS created (a default VPC or default security group).
AWS_DEFAULT_RESOURCE_CHECKS = {"default_vpc_exists", "sg_default_restricts_traffic", "vpc_flow_logs_enabled"}
# Failing (or accepted) results that make a region's resources reachable
# from the internet, raising resources_outside_operating_regions to High.
EXPOSURE_CHECKS = {
    "sg_no_open_admin_ports_ipv4": "security group open to 0.0.0.0/0 on an admin port",
    "sg_no_open_admin_ports_ipv6": "security group open to ::/0 on an admin port",
    "rds_instance_not_public": "publicly accessible RDS instance",
    "rds_snapshot_not_public": "publicly shared RDS snapshot",
    "ebs_snapshot_not_public": "publicly restorable EBS snapshot",
    "resource_policy_no_public_principal": "resource policy allowing Principal \"*\"",
    "s3_block_public_access": "S3 bucket without Block Public Access",
}
POST_CHECKS = {"resources_outside_operating_regions"}
INVENTORY_SECTIONS = ("ec2", "rds", "dynamodb", "elasticache", "kms", "secretsmanager",
                      "ecr", "sns", "ebs", "logs", "s3", "cloudtrail")
INVENTORY_LIST_MAX = 15


def parse_operating_regions(path):
    """(sorted regions or None, warnings) from the "- Operating Regions:" line
    in engagement-info.md's Report Metadata section. None means none were
    declared (no file, no line, or a blank value)."""
    if not path or not os.path.exists(path):
        return None, []
    in_metadata = False
    with open(path) as f:
        for line in f:
            s = line.strip()
            if s.startswith("## "):
                in_metadata = s[3:].strip().lower() == "report metadata"
                continue
            m = re.match(r"^-\s*Operating Regions:\s*(.*)$", s, re.IGNORECASE) if in_metadata else None
            if not m:
                continue
            tokens = [t for t in re.split(r"[,\s]+", m.group(1)) if t]
            bad = [t for t in tokens if not REGION_RE.match(t)]
            warnings = [f"Operating Regions in {os.path.basename(path)}: ignored {', '.join(repr(t) for t in bad)} "
                        "(not region names like us-east-1)."] if bad else []
            return sorted({t for t in tokens if REGION_RE.match(t)}) or None, warnings
    return None, []


def _region_lookup(snap):
    """({resource id: region} for results whose resource string doesn't carry
    its region, {ids of resources AWS created by default})."""
    ec2 = snap.get("ec2") or {}
    lookup, defaults = {}, set()
    for sg in ec2.get("security_groups") or []:
        lookup[sg.get("group_id")] = sg.get("region")
        if sg.get("group_name") == "default":
            defaults.add(sg.get("group_id"))
    for v in ec2.get("vpcs") or []:
        lookup[v.get("vpc_id")] = v.get("region")
        if v.get("is_default"):
            defaults.add(v.get("vpc_id"))
    for i in ec2.get("instances") or []:
        lookup[i.get("instance_id")] = i.get("region")
    for b in (snap.get("s3") or {}).get("buckets") or []:
        lookup[b.get("name")] = b.get("region")
    return lookup, defaults


def _finding_region(resource, explicit, lookup):
    if explicit:
        return explicit
    res = str(resource or "")
    if REGION_RE.match(res):
        return res
    m = _TRAILING_REGION_RE.search(res)
    if m:
        return m.group(1)
    return lookup.get(res) or lookup.get(res.split(" ", 1)[0])


CLOUDFRONT_WAF_LOG_REGION = "us-east-1"


def _cloudfront_waf_log_groups(snap):
    """{log group name: [web ACL name, ...]} for this account's us-east-1 log
    groups that a CloudFront-scope WAF web ACL logs to. CloudFront is global,
    and AWS accepts a CloudWatch Logs destination for its web ACLs only in
    us-east-1, so such a group has to be there whatever the operating
    regions. The status comes from the collected logging configuration, not
    from the group's aws-waf-logs- name, which any group can carry. Empty
    when the snapshot has no wafv2 section (collected before it existed) or
    the call failed, so nothing is left out."""
    configs = (snap.get("wafv2") or {}).get("cloudfront_logging") or []
    account_id = snap.get("account_id")
    groups = {}
    for c in configs:
        for dest in c.get("log_destinations") or []:
            # arn:aws:logs:us-east-1:<account>:log-group:<name>[:*]
            parts = dest.split(":")
            if (len(parts) >= 7 and parts[2] == "logs" and parts[3] == CLOUDFRONT_WAF_LOG_REGION
                    and parts[4] == account_id and parts[5] == "log-group"):
                groups.setdefault(parts[6], []).append(c.get("web_acl_name") or c.get("web_acl_arn"))
    return groups


def _required_outside(snap):
    """{region: [label, ...]} of resources AWS requires in that region for a
    global service, which _region_inventory leaves out. So far only log
    groups that CloudFront WAF web ACLs log to."""
    waf = _cloudfront_waf_log_groups(snap)
    out = {}
    for g in (snap.get("logs") or {}).get("log_groups") or []:
        if g.get("region") == CLOUDFRONT_WAF_LOG_REGION and g.get("name") in waf:
            acls = ", ".join(sorted(set(waf[g["name"]])))
            out.setdefault(g["region"], []).append(
                f"log group {g['name']} (logging destination for CloudFront WAF web ACL {acls})")
    return out


def _region_inventory(snap):
    """{region: [label, ...]} of resources a person created (AWS defaults
    excluded), or None when the snapshot has none of the sections it's built
    from. AWS-managed KMS keys and service-owned secrets are already excluded
    or flagged by the collector. A log group that a CloudFront WAF web ACL
    logs to is left out too: AWS requires it in us-east-1 (see
    _required_outside)."""
    if not any(s in snap for s in INVENTORY_SECTIONS):
        return None
    inv = {}
    waf_log_groups = _cloudfront_waf_log_groups(snap)

    def add(region, label):
        if region:
            inv.setdefault(region, []).append(label)

    account_id = snap.get("account_id")
    ec2 = snap.get("ec2") or {}
    for i in ec2.get("instances") or []:
        if i.get("state") not in ("terminated", "shutting-down"):
            add(i.get("region"), f"EC2 instance {i.get('instance_id')}")
    for v in ec2.get("vpcs") or []:
        if not v.get("is_default"):
            add(v.get("region"), f"VPC {v.get('vpc_id')}")
    for sg in ec2.get("security_groups") or []:
        if sg.get("group_name") != "default":
            add(sg.get("region"), f"security group {sg.get('group_id')}")
    rds = snap.get("rds") or {}
    for d in rds.get("instances") or []:
        add(d.get("region"), f"RDS instance {d.get('id')}")
    for c in rds.get("clusters") or []:
        add(c.get("region"), f"RDS cluster {c.get('id') or c.get('cluster_id')}")
    for s in rds.get("snapshots") or []:
        add(s.get("region"), f"RDS {s.get('kind') or ''} snapshot {s.get('id')}".replace("  ", " "))
    for t in (snap.get("dynamodb") or {}).get("tables") or []:
        add(t.get("region"), f"DynamoDB table {t.get('name')}")
    ec = snap.get("elasticache") or {}
    for g in ec.get("replication_groups") or []:
        add(g.get("region"), f"ElastiCache replication group {g.get('id')}")
    for c in ec.get("clusters") or []:
        add(c.get("region"), f"ElastiCache cluster {c.get('id')}")
    for k in (snap.get("kms") or {}).get("keys") or []:
        add(k.get("region"), f"KMS key {(k.get('aliases') or [k.get('key_id')])[0]}")
    for s in (snap.get("secretsmanager") or {}).get("secrets") or []:
        if not s.get("owning_service"):
            add(s.get("region"), f"secret {s.get('name')}")
    for r in (snap.get("ecr") or {}).get("repositories") or []:
        add(r.get("region"), f"ECR repository {r.get('name')}")
    for t in (snap.get("sns") or {}).get("topics") or []:
        add(t.get("region"), f"SNS topic {t.get('name')}")
    for v in (snap.get("ebs") or {}).get("volumes") or []:
        add(v.get("region"), f"EBS volume {v.get('volume_id')}")
    for g in (snap.get("logs") or {}).get("log_groups") or []:
        if g.get("region") == CLOUDFRONT_WAF_LOG_REGION and g.get("name") in waf_log_groups:
            continue
        add(g.get("region"), f"log group {g.get('name')}")
    for b in (snap.get("s3") or {}).get("buckets") or []:
        add(b.get("region"), f"S3 bucket {b.get('name')}")
    # A single-region trail this account owns lives in its home region; a
    # multi-region or organization trail (another account's ARN) doesn't.
    for t in (snap.get("cloudtrail") or {}).get("trails") or []:
        parts = (t.get("trail_arn") or "").split(":")
        if len(parts) > 4 and not t.get("is_multi_region_trail") and parts[4] == account_id:
            add(parts[3], f"CloudTrail trail {t.get('name')}")
    return inv


def _region_deny_scp(exceptions, operating):
    """(denied regions: set, or "all" for every non-operating region; the
    evidence note; warnings) from an attested region_deny_scp in --exceptions.
    An invalid or incomplete attestation is ignored, with a warning."""
    a = (exceptions or {}).get("region_deny_scp") or {}
    if a.get("attested") is not True:
        return set(), None, []
    name = "region_deny_scp not applied"
    missing = [k for k in ("attested_by", "attested_date", "policy_id", "denied_regions", "note") if not a.get(k)]
    if missing:
        return set(), None, [f"{name}: missing {', '.join(missing)}."]
    if not _parse_iso_date(a["attested_date"]):
        return set(), None, [f"{name}: attested_date {a['attested_date']!r} is not a YYYY-MM-DD date."]
    denied = a["denied_regions"]
    if denied == "all_non_operating":
        if not operating:
            return set(), None, [f"{name}: denied_regions is \"all_non_operating\" but engagement-info.md "
                                 "declares no Operating Regions."]
        denied = "all"
    elif not (isinstance(denied, list) and denied and all(isinstance(r, str) and REGION_RE.match(r) for r in denied)):
        return set(), None, [f"{name}: denied_regions must be \"all_non_operating\" or a list of region names."]
    else:
        denied = set(denied)
    note = (f"SCP {a['policy_id']} attested by {a['attested_by']} on {a['attested_date']} "
            f"(not auto-verifiable from a member account): {a['note']}")
    return denied, note, []


def _apply_operating_regions(findings, operating, denied, scp_note, inventory, defaults):
    """Rate region-level and AWS-default failures outside the operating
    regions as Informational advisories, or pass them where an attested SCP denies the
    region and nothing was found there. Findings are changed in place."""
    if not operating:
        return
    for f in findings:
        region = f.get("region")
        if not region or region in operating or f["status"] != "fail":
            continue
        is_default = f["resource"].split(" ", 1)[0] in defaults
        if f["check_id"] not in REGION_LEVEL_CHECKS and not (f["check_id"] in AWS_DEFAULT_RESOURCE_CHECKS and is_default):
            continue
        f["outside_operating_regions"] = True
        scp_covers = denied == "all" or region in denied
        if scp_covers and not (inventory or {}).get(region):
            f["status"] = "pass"
            f["evidence"] += f" Outside the operating regions, and denied by an organization SCP: {scp_note}"
            continue
        f["advisory"] = True
        f["severity"] = "Informational"
        prefix = ("Advisory, outside the operating regions: unused regions still need this control, because "
                  "activity there would otherwise go unseen. ")
        if scp_covers:
            prefix += ("An SCP is attested to deny this region, but resources were found in it, so the "
                       "attestation isn't applied here (see resources_outside_operating_regions). ")
        f["evidence"] = prefix + f["evidence"]


def _resource_id(resource):
    """The bare ID in a finding's resource string: without a trailing
    " (region)" or " (vpc-...)", and without a "kind:" prefix such as
    "instance:" or "kms:" (an ARN is kept whole)."""
    res = re.sub(r"\s+\([^)]*\)$", "", str(resource or ""))
    if ":" in res and not res.startswith("arn:"):
        res = res.split(":", 1)[1]
    return res


def _is_exposure(f):
    # Every exposure check is Critical or High by default; a result rated
    # lower isn't reachable from the internet (s3_block_public_access on a
    # bucket the account-level setting already covers is Low).
    return (f["check_id"] in EXPOSURE_CHECKS and f["status"] in ("fail", "accepted")
            and f["severity"] in ("Critical", "High"))


def _out_of_region_resources(region, labels, findings):
    """One entry per resource in `region`: its type and ID, why it's
    internet-exposed (if it is), and the other failing or accepted findings
    against it - the detail behind the region's finding, for the report's
    appendix and the remediation tracker."""
    related = {}
    for f in findings:
        if f.get("region") == region and f["status"] in ("fail", "accepted"):
            related.setdefault(_resource_id(f["resource"]), []).append(f)
    out = []
    for label in labels:
        kind, rid = label.rsplit(" ", 1)
        fs = related.get(rid, [])
        out.append({
            "type": kind,
            "id": rid,
            "exposure": [EXPOSURE_CHECKS[f["check_id"]] for f in fs if _is_exposure(f)],
            "findings": [{"check_id": f["check_id"], "severity": f["severity"], "status": f["status"]}
                         for f in sorted(fs, key=lambda f: f["check_id"])],
        })
    return out


def check_resources_outside_operating_regions(snap, operating, findings, inventory):
    """One result per collected region outside the operating regions. Run
    after every other check: internet exposure comes from their findings.
    A failing result carries the full per-resource list in "resources"; the
    evidence names at most INVENTORY_LIST_MAX of them."""
    if inventory is None or not operating:
        return None
    exposed = {}
    for f in findings:
        if _is_exposure(f) and f.get("region"):
            exposed.setdefault(f["region"], []).append(f"{f['resource']} ({EXPOSURE_CHECKS[f['check_id']]})")
    regions = sorted((set(snap.get("regions") or []) | set(inventory)) - set(operating))
    required = _required_outside(snap)
    results = []
    for region in regions:
        items = inventory.get(region) or []
        note = ""
        if required.get(region):
            note = (" Not counted, because AWS requires them in this region for a global service: "
                    + "; ".join(required[region]) + ".")
        if not items:
            results.append({"resource": region, "region": region, "status": "pass",
                            "evidence": "No resources found apart from AWS defaults (default VPC and security "
                                        "group, AWS-managed keys)." + note})
            continue
        kinds = {}
        for label in items:
            kind = label.rsplit(" ", 1)[0]
            kinds[kind] = kinds.get(kind, 0) + 1
        shown = items[:INVENTORY_LIST_MAX]
        evidence = (f"{len(items)} resource(s) outside the operating regions ({', '.join(operating)}): "
                    + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) + ". "
                    + "; ".join(shown)
                    + (f"; and {len(items) - len(shown)} more (all listed in the report's appendix and the "
                       "remediation tracker)." if len(items) > len(shown) else "."))
        if exposed.get(region):
            evidence += " Internet-exposed: " + "; ".join(exposed[region]) + "."
        evidence += note
        results.append({"resource": region, "region": region, "status": "fail",
                        "severity": "High" if exposed.get(region) else "Medium", "evidence": evidence,
                        "resources": _out_of_region_resources(region, items, findings)})
    return results


def compare_with_securityhub(snap, findings, checks_evaluated):
    """Each evaluated check with Security Hub CSPM counterparts
    (securityhub_map), compared with Security Hub's own findings for those
    controls in the collected regions. Informational: it changes no finding.
    A check fails here if any of its results failed or was accepted, and
    Security Hub fails if any active, unsuppressed finding for its controls
    is FAILED."""
    sh = snap.get("securityhub")
    if sh is None:
        return {"available": False, "reason": "The snapshot has no Security Hub data.", "rows": []}
    enabled = [r for r in sh.get("regions") or [] if r.get("enabled")]
    if not enabled:
        return {"available": False, "reason": "Security Hub CSPM isn't enabled in any collected region.",
                "rows": []}
    if not any("control_findings" in r for r in enabled):
        return {"available": False, "reason": "The snapshot predates collection of Security Hub findings "
                                              "(collector v0.7.0).", "rows": []}
    if not any(r.get("standards") for r in enabled):
        return {"available": False, "reason": "Security Hub CSPM is enabled but no security standard is turned "
                                              "on in any collected region, so it has no control findings to "
                                              "compare.", "rows": []}
    compared = sorted(r["region"] for r in enabled if r.get("control_findings") is not None)
    failed_regions = sorted(r["region"] for r in enabled if r.get("control_findings") is None)
    unique = {}
    for r in enabled:
        for x in r.get("control_findings") or []:
            unique.setdefault(x.get("id") or id(x), x)
    by_control = {}
    for x in unique.values():
        by_control.setdefault(x.get("control_id"), []).append(x)

    rows = []
    for check_id in checks_evaluated:
        controls = SECURITYHUB_CONTROLS.get(check_id)
        if not controls:
            continue
        ours = [f for f in findings if f["check_id"] == check_id]
        ours_failed = sorted({f["resource"] for f in ours if f["status"] in ("fail", "accepted")})
        theirs = [x for c in controls for x in by_control.get(c, [])]
        suppressed = [x for x in theirs if x.get("workflow") == "SUPPRESSED"]
        sh_failed = sorted({x.get("resource_id") or "?" for x in theirs
                            if x.get("status") == "FAILED" and x.get("workflow") != "SUPPRESSED"})
        evaluated = any(x.get("status") in ("PASSED", "FAILED") for x in theirs)
        if not evaluated:
            outcome = "not_evaluated"
        elif bool(ours_failed) == bool(sh_failed):
            outcome = "agree"
        else:
            outcome = "security_hub_only" if sh_failed else "audit_only"
        rows.append({
            "check_id": check_id,
            "controls": controls,
            "outcome": outcome,
            "audit": {"failed": len(ours_failed), "passed": sum(1 for f in ours if f["status"] == "pass"),
                      "failed_resources": ours_failed},
            "security_hub": {"failed": len(sh_failed),
                             "passed": len({x.get("resource_id") for x in theirs if x.get("status") == "PASSED"}),
                             "suppressed": len(suppressed), "failed_resources": sh_failed},
            "scope_note": SCOPE_NOTES.get(check_id),
        })
    return {"available": True, "reason": None, "regions": compared, "regions_failed": failed_regions,
            "rows": rows}


def _services_not_offered(snap):
    return {section: data["not_offered"] for section, data in snap.items()
            if isinstance(data, dict) and data.get("not_offered")}


def _service_availability_source(snap):
    services = ((snap.get("service_availability") or {}).get("services") or {}).values()
    sources = sorted({e.get("source") for e in services if e.get("source")})
    return ", ".join(sources) or None


def _region_warnings(snap, operating):
    """Warnings about the declared operating regions and what was collected,
    and {check_id: [reason]} for checks the gaps leave incomplete."""
    warnings, incomplete = [], {}
    collected = set(snap.get("regions") or [])
    opt_in = snap.get("region_opt_in_status")
    enabled = snap.get("enabled_regions")
    if operating:
        for r in operating:
            if opt_in and opt_in.get(r) == "not-opted-in":
                warnings.append(f"Operating region {r} is not enabled for this account (opt-in region not opted in).")
        missing = [r for r in operating if r not in collected and not (opt_in and opt_in.get(r) == "not-opted-in")]
        if missing:
            warnings.append(f"Operating region(s) not collected: {', '.join(missing)}. Their region-level "
                            "controls weren't checked. Collect with --all-regions.")
            for c in REGION_LEVEL_CHECKS:
                incomplete[c] = [f"operating region(s) not collected: {', '.join(missing)}"]
    if enabled is None:
        if operating:
            warnings.append("The snapshot doesn't record which regions are enabled, so resources in regions "
                            "that weren't collected can't be ruled out. Collect again with the current collector.")
    else:
        uncollected = sorted(set(enabled) - collected)
        if uncollected and operating:
            incomplete["resources_outside_operating_regions"] = [
                f"enabled region(s) not collected: {', '.join(uncollected)}"]
    return warnings, incomplete


# ---------------------------------------------------------------------------
# Audit result. An audit passes when nothing at or above the remediation
# threshold (default Medium: Critical, High and Medium) is open or only
# risk-accepted, every finding below it (Low) is remediated or accepted, and
# every applicable check was evaluated completely. Informational findings -
# out-of-region advisories, and Lows with no control in the audited
# framework - never block; they're communicated to management with the
# accepted Lows. A principal matched by accepted_admin_principals is an
# administrator by design rather than an accepted risk, so it doesn't block.
# ---------------------------------------------------------------------------

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
DEFAULT_REMEDIATE_THRESHOLD = "Medium"


def parse_pass_criteria(path):
    """(remediation threshold, warnings) from the "- Pass Criteria:" line in
    engagement-info.md's Report Metadata: the lowest severity that must be
    remediated (Critical, High, Medium or Low; default Medium). Findings
    below it must be remediated or risk-accepted."""
    if not path or not os.path.exists(path):
        return DEFAULT_REMEDIATE_THRESHOLD, []
    in_metadata = False
    with open(path) as f:
        for line in f:
            s = line.strip()
            if s.startswith("## "):
                in_metadata = s[3:].strip().lower() == "report metadata"
                continue
            m = re.match(r"^-\s*Pass Criteria:\s*(.*)$", s, re.IGNORECASE) if in_metadata else None
            if not m or not m.group(1).strip():
                continue
            found = [sev for sev in SEVERITIES[:4] if re.search(rf"\b{sev}\b", m.group(1), re.IGNORECASE)]
            if len(found) != 1:
                return DEFAULT_REMEDIATE_THRESHOLD, [
                    f"Pass Criteria {m.group(1).strip()!r} in {os.path.basename(path)} doesn't name exactly one of "
                    f"Critical, High, Medium or Low; using the default ({DEFAULT_REMEDIATE_THRESHOLD})."]
            return found[0], []
    return DEFAULT_REMEDIATE_THRESHOLD, []


# What "- Below-Threshold Findings:" in engagement-info.md sets for open
# findings below the Pass Criteria threshold: "remediate_or_accept" (the
# default) blocks a pass until each is remediated or risk-accepted;
# "communicate" lets them stand open and lists them for management.
BELOW_THRESHOLD_MODES = {"remediate or accept": "remediate_or_accept", "communicate": "communicate"}
DEFAULT_BELOW_THRESHOLD = "remediate_or_accept"


def parse_below_threshold(path):
    """(mode, warnings) from the "- Below-Threshold Findings:" line in
    engagement-info.md's Report Metadata. Blank or absent is the default."""
    if not path or not os.path.exists(path):
        return DEFAULT_BELOW_THRESHOLD, []
    in_metadata = False
    with open(path) as f:
        for line in f:
            s = line.strip()
            if s.startswith("## "):
                in_metadata = s[3:].strip().lower() == "report metadata"
                continue
            m = re.match(r"^-\s*Below-Threshold Findings:\s*(.*)$", s, re.IGNORECASE) if in_metadata else None
            if not m or not m.group(1).strip():
                continue
            value = re.sub(r"[^a-z ]", "", m.group(1).strip().lower()).strip()
            if value in BELOW_THRESHOLD_MODES:
                return BELOW_THRESHOLD_MODES[value], []
            return DEFAULT_BELOW_THRESHOLD, [
                f"Below-Threshold Findings {m.group(1).strip()!r} in {os.path.basename(path)} isn't "
                "'Remediate or accept' or 'Communicate'; using the default (Remediate or accept)."]
    return DEFAULT_BELOW_THRESHOLD, []


def parse_conditional_pass(path):
    """(allowed, warnings) from the "- Conditional Pass:" line in
    engagement-info.md's Report Metadata: "Allowed" or "Not allowed" (blank
    or absent means not allowed)."""
    if not path or not os.path.exists(path):
        return False, []
    in_metadata = False
    with open(path) as f:
        for line in f:
            s = line.strip()
            if s.startswith("## "):
                in_metadata = s[3:].strip().lower() == "report metadata"
                continue
            m = re.match(r"^-\s*Conditional Pass:\s*(.*)$", s, re.IGNORECASE) if in_metadata else None
            if not m or not m.group(1).strip():
                continue
            value = re.sub(r"[^a-z ]", "", m.group(1).strip().lower()).strip()
            if value in ("allowed", "not allowed"):
                return value == "allowed", []
            return False, [f"Conditional Pass {m.group(1).strip()!r} in {os.path.basename(path)} isn't 'Allowed' or "
                           "'Not allowed'; treating it as not allowed."]
    return False, []


def _rate_unmapped(findings):
    """Mark findings with no control in the audited framework, and rate the
    Low ones Informational. Medium and above keep their severity: a public
    snapshot is a risk whether or not the benchmark covers the service."""
    for f in findings:
        refs = [str(v) for v in (f.get("refs") or {}).values() if v]
        if refs and all(r.startswith("Not ") for r in refs):
            f["outside_framework"] = True
            if f["severity"] == "Low":
                f["severity"] = "Informational"


# Acceptances that record intended use rather than a risk accepted in place
# of a fix. They don't block a pass, and they're communicated to management.
BY_DESIGN_KINDS = {"expected_admin_principal", "documented_break_glass"}


def audit_result(findings, threshold, skipped, skipped_reasons, incomplete, below=DEFAULT_BELOW_THRESHOLD,
                 conditional=False, as_of=None):
    """PASS, PASS WITH CONDITIONS or NOT PASSING, with every finding or
    check that blocks a pass and every condition. below is the
    Below-Threshold Findings mode: with "communicate", an open finding below
    the threshold doesn't block, and is communicated. conditional is the
    engagement's Conditional Pass setting: when allowed, a risk-accepted
    finding at the threshold severity whose remediation plan isn't overdue
    on as_of (the collection date) is a condition, not a blocker."""
    must = SEVERITIES[:SEVERITIES.index(threshold) + 1]
    blocking = []
    conditions = []
    for f in findings:
        sev, status = f["severity"], f["status"]
        if sev == "Informational" or status == "pass":
            continue
        kind = (f.get("acceptance") or {}).get("kind")
        if status == "fail" and sev not in must and below == "communicate":
            continue
        if status == "fail":
            reason = "open" if sev in must else "open, not remediated or risk-accepted"
        elif status == "accepted" and sev in must and kind not in BY_DESIGN_KINDS:
            reason = "risk-accepted, but must be remediated at this severity"
            plan = (f.get("acceptance") or {}).get("remediation_plan")
            if plan:
                due = _parse_iso_date(plan["target_date"])
                if sev != threshold:
                    reason = (f"risk-accepted with a remediation plan, but only {threshold} findings can be "
                              "conditions of a pass")
                elif as_of and due < as_of:
                    reason = f"remediation plan overdue (due {plan['target_date']})"
                elif not conditional:
                    reason = ("risk-accepted with a remediation plan, but this engagement doesn't allow a "
                              "conditional pass")
                else:
                    conditions.append({"check_id": f["check_id"], "resource": f["resource"], "severity": sev,
                                       **{k: plan[k] for k in REMEDIATION_PLAN_FIELDS}})
                    continue
        else:
            continue
        blocking.append({"check_id": f["check_id"], "resource": f["resource"], "severity": sev, "reason": reason})
    for c in skipped:
        if c not in skipped_reasons:
            blocking.append({"check_id": c, "resource": None, "severity": None,
                             "reason": "not evaluated: the snapshot lacked the data it needs"})
    for c in incomplete:
        blocking.append({"check_id": c, "resource": None, "severity": None,
                         "reason": "incomplete: " + "; ".join(incomplete[c])})
    counts = {}
    for b in blocking:
        key = f"{b['severity']} {b['reason']}" if b["severity"] else b["reason"].split(":")[0]
        counts[key] = counts.get(key, 0) + 1
    communicated = [f for f in findings if f["status"] != "pass" and (
        f["severity"] == "Informational" or (f["status"] == "accepted" and f["severity"] not in must)
        or (f.get("acceptance") or {}).get("kind") in BY_DESIGN_KINDS
        or (below == "communicate" and f["status"] == "fail" and f["severity"] not in must))]
    return {
        "result": "NOT PASSING" if blocking else "PASS WITH CONDITIONS" if conditions else "PASS",
        "remediate_threshold": threshold,
        "below_threshold": below,
        "conditional_pass_allowed": conditional,
        "conditions": conditions,
        "must_remediate": must,
        "blocking_counts": counts,
        "blocking": blocking,
        "communicated_to_management": len(communicated),
    }


CHECK_FUNCS = {
    "root_mfa_enabled": check_root_mfa_enabled,
    "root_hardware_mfa": check_root_hardware_mfa,
    "root_no_access_keys": check_root_no_access_keys,
    "root_not_used_routinely": check_root_not_used_routinely,
    "account_security_contact_registered": check_account_security_contact_registered,
    "iam_password_policy_length": check_iam_password_policy_length,
    "iam_password_policy_reuse": check_iam_password_policy_reuse,
    "iam_user_mfa_console_access": check_iam_user_mfa_console_access,
    "iam_credentials_unused_45d": check_iam_credentials_unused_45d,
    "iam_access_key_rotation_90d": check_iam_access_key_rotation_90d,
    "iam_permissions_via_group_only": check_iam_permissions_via_group_only,
    "iam_no_full_admin_policy": check_iam_no_full_admin_policy,
    "iam_support_role_exists": check_iam_support_role_exists,
    "s3_block_public_access": check_s3_block_public_access,
    "s3_bucket_https_only": check_s3_bucket_https_only,
    "s3_bucket_mfa_delete": check_s3_bucket_mfa_delete,
    "s3_bucket_logging_enabled": check_s3_bucket_logging_enabled,
    "cloudtrail_multi_region_enabled": check_cloudtrail_multi_region_enabled,
    "cloudtrail_log_file_validation": check_cloudtrail_log_file_validation,
    "cloudtrail_bucket_access_logging": check_cloudtrail_bucket_access_logging,
    "cloudtrail_kms_encryption": check_cloudtrail_kms_encryption,
    "vpc_flow_logs_enabled": check_vpc_flow_logs_enabled,
    "sg_no_open_admin_ports_ipv4": check_sg_no_open_admin_ports_ipv4,
    "sg_no_open_admin_ports_ipv6": check_sg_no_open_admin_ports_ipv6,
    "sg_default_restricts_traffic": check_sg_default_restricts_traffic,
    "ec2_imdsv2_required": check_ec2_imdsv2_required,
    "default_vpc_exists": check_default_vpc_exists,
    "guardduty_enabled": check_guardduty_enabled,
    "securityhub_enabled": check_securityhub_enabled,
    "inspector_enabled": check_inspector_enabled,
    "access_analyzer_enabled": check_access_analyzer_enabled,
    "config_recorder_enabled": check_config_recorder_enabled,
    "cloudwatch_log_group_retention": check_cloudwatch_log_group_retention,
    "rds_instance_not_public": check_rds_instance_not_public,
    "rds_storage_encrypted": check_rds_storage_encrypted,
    "rds_backup_retention_7d": check_rds_backup_retention_7d,
    "rds_deletion_protection": check_rds_deletion_protection,
    "rds_snapshot_not_public": check_rds_snapshot_not_public,
    "dynamodb_pitr_enabled": check_dynamodb_pitr_enabled,
    "elasticache_encryption_at_rest": check_elasticache_encryption_at_rest,
    "elasticache_encryption_in_transit": check_elasticache_encryption_in_transit,
    "kms_cmk_rotation_enabled": check_kms_cmk_rotation_enabled,
    "secrets_rotation_enabled": check_secrets_rotation_enabled,
    "resource_policy_no_public_principal": check_resource_policy_no_public_principal,
    "ebs_default_encryption": check_ebs_default_encryption,
    "ebs_volume_encrypted": check_ebs_volume_encrypted,
    "ebs_snapshot_not_public": check_ebs_snapshot_not_public,
    "ecr_image_scanning": check_ecr_image_scanning,
    "ecr_tag_immutability": check_ecr_tag_immutability,
    # Run after the others, with extra arguments - see run().
    "resources_outside_operating_regions": check_resources_outside_operating_regions,
}


# The collector API operations each check's data comes from (the "operation"
# of a collection_errors entry). A failed call for any of them means the
# check's results may be missing resources.
_CREDENTIAL_REPORT = {"get_credential_report", "list_users"}
_ROOT = {"get_account_summary", "list_virtual_mfa_devices", "get_credential_report",
         "describe_organization", "list_organizations_features"}
_ADMIN_POLICY = {"list_policies", "get_policy_version", "list_entities_for_policy",
                 "list_users", "list_roles", "list_groups",
                 "list_user_policies", "list_role_policies", "list_group_policies",
                 "get_user_policy", "get_role_policy", "get_group_policy"}
_TRAILS = {"describe_trails", "get_trail_status", "get_event_selectors"}
_RDS_DATABASES = {"describe_db_instances", "describe_db_clusters"}
_ELASTICACHE = {"describe_replication_groups", "describe_cache_clusters"}
CHECK_OPERATIONS = {
    "root_mfa_enabled": _ROOT,
    "root_hardware_mfa": _ROOT,
    "root_no_access_keys": _ROOT,
    "root_not_used_routinely": _ROOT,
    "account_security_contact_registered": {"get_alternate_contact"},
    "iam_password_policy_length": {"get_account_password_policy"},
    "iam_password_policy_reuse": {"get_account_password_policy"},
    "iam_user_mfa_console_access": _CREDENTIAL_REPORT,
    "iam_credentials_unused_45d": _CREDENTIAL_REPORT | _ROOT,
    "iam_access_key_rotation_90d": _CREDENTIAL_REPORT,
    "iam_permissions_via_group_only": {"list_users", "list_attached_user_policies",
                                       "list_user_policies", "list_groups_for_user"},
    "iam_no_full_admin_policy": _ADMIN_POLICY,
    "iam_support_role_exists": {"list_entities_for_policy"},
    "s3_block_public_access": {"list_buckets", "get_public_access_block"},
    "s3_bucket_https_only": {"list_buckets", "get_bucket_policy"},
    "s3_bucket_mfa_delete": {"list_buckets", "get_bucket_versioning"},
    "s3_bucket_logging_enabled": {"list_buckets", "get_bucket_logging"},
    "cloudtrail_multi_region_enabled": _TRAILS,
    "cloudtrail_log_file_validation": _TRAILS,
    "cloudtrail_bucket_access_logging": _TRAILS | {"get_bucket_logging"},
    "cloudtrail_kms_encryption": _TRAILS,
    "vpc_flow_logs_enabled": {"describe_vpcs", "describe_flow_logs"},
    "sg_no_open_admin_ports_ipv4": {"describe_security_groups"},
    "sg_no_open_admin_ports_ipv6": {"describe_security_groups"},
    "sg_default_restricts_traffic": {"describe_security_groups"},
    "ec2_imdsv2_required": {"describe_instances"},
    "default_vpc_exists": {"describe_vpcs"},
    "guardduty_enabled": {"list_detectors", "get_detector"},
    "securityhub_enabled": {"describe_hub", "get_enabled_standards"},
    "inspector_enabled": {"batch_get_account_status"},
    "access_analyzer_enabled": {"list_analyzers"},
    "config_recorder_enabled": {"describe_configuration_recorders", "describe_configuration_recorder_status"},
    "cloudwatch_log_group_retention": {"describe_log_groups"},
    "rds_instance_not_public": {"describe_db_instances"},
    "rds_storage_encrypted": _RDS_DATABASES,
    "rds_backup_retention_7d": _RDS_DATABASES,
    "rds_deletion_protection": _RDS_DATABASES,
    "rds_snapshot_not_public": {"describe_db_snapshots", "describe_db_cluster_snapshots",
                                "describe_db_snapshot_attributes", "describe_db_cluster_snapshot_attributes"},
    "dynamodb_pitr_enabled": {"list_tables", "describe_continuous_backups"},
    "elasticache_encryption_at_rest": _ELASTICACHE,
    "elasticache_encryption_in_transit": _ELASTICACHE,
    "kms_cmk_rotation_enabled": {"list_keys", "describe_key", "get_key_rotation_status"},
    "secrets_rotation_enabled": {"list_secrets"},
    "resource_policy_no_public_principal": {"list_keys", "describe_key", "get_key_policy",
                                            "list_secrets", "get_resource_policy",
                                            "describe_repositories", "get_repository_policy",
                                            "list_topics", "get_topic_attributes"},
    "ebs_default_encryption": {"get_ebs_encryption_by_default"},
    "ebs_volume_encrypted": {"describe_volumes"},
    "ebs_snapshot_not_public": {"describe_snapshots"},
    "ecr_image_scanning": {"describe_repositories", "get_registry_scanning_configuration"},
    "ecr_tag_immutability": {"describe_repositories"},
    "resources_outside_operating_regions": {
        "describe_regions", "describe_instances", "describe_vpcs", "describe_security_groups",
        "describe_db_instances", "describe_db_clusters", "describe_db_snapshots", "describe_db_cluster_snapshots",
        "list_tables", "describe_replication_groups", "describe_cache_clusters", "list_keys", "describe_key",
        "list_secrets", "describe_repositories", "list_topics", "describe_volumes", "describe_log_groups",
        "list_buckets", "get_bucket_location", "describe_trails",
    },
}


# The snapshot sections each check reads. The same operation can feed
# different checks from different sections (get_bucket_logging for this
# account's buckets in "s3", for a trail's bucket in "cloudtrail"), so a
# failed call only affects the checks that read the section it failed in.
# Matched on check_id prefix, first match wins; anything unmatched reads "ec2".
_SECTION_BY_PREFIX = (
    ("root_", {"iam", "organization"}),
    ("iam_credentials_unused_45d", {"iam", "organization"}),
    ("account_", {"account_contacts"}),
    ("iam_", {"iam"}),
    ("s3_", {"s3"}),
    ("cloudtrail_", {"cloudtrail"}),
    ("guardduty_", {"guardduty"}),
    ("securityhub_", {"securityhub"}),
    ("inspector_", {"inspector"}),
    ("access_analyzer_", {"access_analyzer"}),
    ("config_", {"config"}),
    ("cloudwatch_log_", {"logs"}),
    ("rds_", {"rds"}),
    ("dynamodb_", {"dynamodb"}),
    ("elasticache_", {"elasticache"}),
    ("kms_", {"kms"}),
    ("secrets_", {"secretsmanager"}),
    ("resource_policy_", {"kms", "secretsmanager", "ecr", "sns"}),
    ("ebs_", {"ebs"}),
    ("ecr_", {"ecr"}),
    ("resources_outside_", {"regions", *INVENTORY_SECTIONS}),
)
CHECK_SECTIONS = {check_id: next((s for p, s in _SECTION_BY_PREFIX if check_id.startswith(p)), {"ec2"})
                  for check_id in CHECK_OPERATIONS}


def _covered_by(error, resources):
    """The resource among `resources` whose value a verified_values entry
    supplied in place of this failed call, or None."""
    call = error.get("call") or ""
    return next((r for r in resources if call.endswith(f"({r})")), None)


def _incomplete_checks(snapshot, check_ids, covered=None):
    """{check_id: [failed call, ...]} for each check whose data depends on an
    API call that failed during collection. An error without a section
    (from an older collector) matches on operation alone. A failed call
    whose value came from verified_values (covered: {check_id: resources})
    doesn't count."""
    errors = snapshot.get("collection_errors") or []
    covered = covered or {}
    incomplete = {}
    for check_id in check_ids:
        calls = [f"{e.get('call')}: {e.get('error_code')}" for e in errors
                 if e.get("operation") in CHECK_OPERATIONS.get(check_id, ())
                 and (e.get("section") is None or e["section"] in CHECK_SECTIONS[check_id])
                 and not _covered_by(e, covered.get(check_id, ()))]
        if calls:
            incomplete[check_id] = calls
    return incomplete


def run(snapshot, framework, exceptions=None, base_dir=None, operating_regions=None,
        remediate_threshold=DEFAULT_REMEDIATE_THRESHOLD, below_threshold=DEFAULT_BELOW_THRESHOLD,
        conditional_pass=False):
    """base_dir is the exceptions file's directory; verified_values evidence
    paths are relative to it. operating_regions is the list declared in
    engagement-info.md (parse_operating_regions), or None."""
    exceptions, attestation_warnings = _validate_root_attestation(exceptions or {})
    exceptions, break_glass_warnings = _validate_break_glass_events(exceptions, base_dir)
    attestation_warnings += break_glass_warnings + _unmatched_break_glass(snapshot, exceptions)
    exceptions, rotation_warnings = _validate_manual_rotation(exceptions, base_dir)
    attestation_warnings += rotation_warnings + _unmatched_manual_rotation_rules(snapshot, exceptions)
    collected_snapshot = snapshot
    snapshot, verified, verified_warnings = _apply_verified_values(snapshot, exceptions, base_dir)
    findings = []
    checks_evaluated = []
    checks_skipped = []
    skipped_reasons = {}
    lookup, defaults = _region_lookup(snapshot)

    def add_findings(check_id, meta, results):
        for r in results:
            findings.append({
                "check_id": check_id,
                "title": meta["title"],
                "area": meta["area"],
                # A check can rate an individual result differently from its
                # default (e.g. s3_block_public_access when the account-level
                # setting already covers the bucket).
                "severity": r.get("severity", meta["severity"]),
                "remediation": meta["remediation"],
                "refs": meta["refs"] if framework == "all" else {framework: meta["refs"].get(framework)},
                "resource": r["resource"],
                # None for a global resource (an IAM user, the account).
                "region": _finding_region(r["resource"], r.get("region"), lookup),
                "status": r["status"],
                "evidence": r["evidence"],
                **({"resources": r["resources"]} if "resources" in r else {}),
                **({"acceptance": r["acceptance"]} if "acceptance" in r else {}),
            })

    selected = {c: m for c, m in CHECKS_META.items() if framework == "all" or framework in m["refs"]}
    for check_id, meta in selected.items():
        if check_id in POST_CHECKS:
            continue
        func = CHECK_FUNCS[check_id]
        # Only the handful of checks that actually use --exceptions declare
        # the parameter; everything else keeps its original one-arg signature.
        if "exceptions" in inspect.signature(func).parameters:
            results = func(snapshot, exceptions=exceptions)
        else:
            results = func(snapshot)
        if results is None:
            checks_skipped.append(check_id)
            continue
        checks_evaluated.append(check_id)
        add_findings(check_id, meta, results)

    inventory = _region_inventory(snapshot)
    denied, scp_note, scp_warnings = _region_deny_scp(exceptions, operating_regions)
    _apply_operating_regions(findings, operating_regions, denied, scp_note, inventory, defaults)

    check_id = "resources_outside_operating_regions"
    if check_id in selected:
        results = check_resources_outside_operating_regions(snapshot, operating_regions, findings, inventory)
        if results is None:
            checks_skipped.append(check_id)
            if inventory is not None and not operating_regions:
                skipped_reasons[check_id] = "no Operating Regions are declared in engagement-info.md"
        else:
            checks_evaluated.append(check_id)
            add_findings(check_id, selected[check_id], results)

    _rate_unmapped(findings)

    for f in findings:
        entry = verified.get(f["check_id"], {}).get(f["resource"])
        if entry:
            f["verified_value"] = True
            f["evidence"] += (
                f" Not readable by the audit role; value verified by {entry['verified_by']} on "
                f"{entry['verified_date']}: {entry['note']} (evidence: {entry['evidence']}, "
                f"SHA-256 {entry['sha256']})."
            )

    exceptions_warnings = (attestation_warnings + verified_warnings + scp_warnings
                           + _apply_accepted_findings(findings, exceptions, snapshot))

    region_warnings, region_incomplete = _region_warnings(snapshot, operating_regions)
    incomplete = _incomplete_checks(collected_snapshot, checks_evaluated, verified)
    for c, reasons in region_incomplete.items():
        if c in checks_evaluated:
            incomplete[c] = incomplete.get(c, []) + reasons
    for f in findings:
        if f["check_id"] in incomplete:
            f["collection_incomplete"] = True

    failed = [f for f in findings if f["status"] == "fail"]
    passed = [f for f in findings if f["status"] == "pass"]
    accepted = [f for f in findings if f["status"] == "accepted"]
    by_severity = {}
    for f in failed:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1

    summary = {
        "account_id": snapshot.get("account_id"),
        "collected_at": snapshot.get("collected_at"),
        # The code that evaluated these findings, and the code that collected
        # the snapshot they came from (None for a snapshot from before the
        # collector recorded it).
        "tool_version": tool_version(),
        "snapshot_tool_version": snapshot.get("tool_version"),
        "framework": framework,
        "total_findings": len(findings),
        "failed": len(failed),
        "passed": len(passed),
        "accepted": len(accepted),
        "by_severity": by_severity,
        "checks_evaluated": checks_evaluated,
        "checks_skipped": checks_skipped,
        # Why a check was skipped, when the reason isn't missing data.
        "checks_skipped_reasons": skipped_reasons,
        # None: no Operating Regions declared, so every collected region was
        # treated as operating.
        "operating_regions": operating_regions,
        "regions_collected": snapshot.get("regions"),
        "enabled_regions": snapshot.get("enabled_regions"),
        "region_deny_scp": ({"denied_regions": "all non-operating" if denied == "all" else sorted(denied),
                             "note": scp_note} if scp_note else None),
        "region_warnings": region_warnings,
        # {section: [region]}: collected regions where AWS doesn't offer the
        # section's service, so they weren't queried and have no findings.
        "services_not_offered": _services_not_offered(snapshot),
        # Informational: each check's result next to Security Hub CSPM's for
        # the same controls (compare_with_securityhub).
        "securityhub_comparison": compare_with_securityhub(snapshot, findings, checks_evaluated),
        # Where that came from: "ssm", "boto3 <version>" or None (older snapshot).
        "service_availability_source": _service_availability_source(snapshot),
        "advisory_findings": sum(1 for f in findings if f.get("advisory")),
        "audit_result": audit_result(findings, remediate_threshold, checks_skipped, skipped_reasons, incomplete,
                                     below_threshold, conditional_pass, _reference_now(snapshot).date()),
        # False: the snapshot predates collection_errors, so a failed call
        # can't be told from an empty result.
        "collection_errors_recorded": "collection_errors" in snapshot,
        "collection_errors": snapshot.get("collection_errors"),
        "checks_incomplete": incomplete,
        # Failed calls whose value came from verified_values instead.
        "verified_values": [
            {"check_id": c, "resource": r, "value": e["value"], "verified_by": e["verified_by"],
             "verified_date": e["verified_date"], "evidence": e["evidence"], "sha256": e["sha256"],
             "covers": [err.get("call") for err in (collected_snapshot.get("collection_errors") or [])
                        if _covered_by(err, (r,))]}
            for c, by_resource in verified.items() for r, e in by_resource.items()
        ],
        "exceptions_applied": bool(exceptions),
        "exceptions_warnings": exceptions_warnings,
    }

    return {"summary": summary, "findings": findings}


def version_warnings(summary):
    """Warnings about the code that produced these findings: not a release,
    or different code for collection and checks."""
    checks, collected = summary.get("tool_version"), summary.get("snapshot_tool_version")
    warnings = []
    problem = version_problem(checks)
    if problem:
        warnings.append(f"Checks: {problem}.")
    problem = version_problem(collected)
    if problem:
        warnings.append(f"Snapshot: {problem}.")
    if checks and collected and checks != collected:
        warnings.append(f"The snapshot was collected with tool version {collected} but checked with {checks}.")
    return warnings


def main():
    parser = argparse.ArgumentParser(description="Evaluate an aws-audit snapshot against a compliance framework.")
    parser.add_argument("snapshot", help="path to the snapshot JSON produced by collect_aws_data.py")
    parser.add_argument("--framework", choices=sorted(FRAMEWORK_KEYS | {"all"}), default="cis")
    parser.add_argument("--exceptions", help="path to an exceptions JSON file - see references/exceptions-and-exclusions.md")
    parser.add_argument("--engagement-info",
                        help="engagement-info.md, read for its Operating Regions (default: next to the snapshot, "
                             "if present)")
    parser.add_argument("-o", "--output", default="findings.json")
    args = parser.parse_args()

    with open(args.snapshot) as f:
        snapshot = json.load(f)

    exceptions = load_exceptions(args.exceptions)

    info_path = args.engagement_info or os.path.join(os.path.dirname(os.path.abspath(args.snapshot)),
                                                     "engagement-info.md")
    if args.engagement_info and not os.path.exists(args.engagement_info):
        parser.error(f"--engagement-info {args.engagement_info} not found")
    operating_regions, parse_warnings = parse_operating_regions(info_path)
    threshold, criteria_warnings = parse_pass_criteria(info_path)
    below, below_warnings = parse_below_threshold(info_path)
    conditional, conditional_warnings = parse_conditional_pass(info_path)

    base_dir = os.path.dirname(os.path.abspath(args.exceptions)) if args.exceptions else None
    result = run(snapshot, args.framework, exceptions, base_dir, operating_regions, threshold, below, conditional)
    result["summary"]["region_warnings"] = (parse_warnings + criteria_warnings + below_warnings + conditional_warnings
                                            + result["summary"]["region_warnings"])

    with open(args.output, "w") as f:
        json.dump(result, f, indent=2, default=str)

    accepted_count = result["summary"]["accepted"]
    accepted_suffix = f" / {accepted_count} accepted" if accepted_count else ""
    print(
        f"{result['summary']['failed']} failed / {result['summary']['passed']} passed{accepted_suffix} "
        f"({len(result['summary']['checks_evaluated'])} checks evaluated, "
        f"{len(result['summary']['checks_skipped']) - len(result['summary']['checks_skipped_reasons'])} "
        f"skipped for missing data, "
        + (f"{len(result['summary']['checks_skipped_reasons'])} skipped for another reason, "
           if result['summary']['checks_skipped_reasons'] else "") +
        f"{len(result['summary']['checks_incomplete'])} incomplete because of collection errors). "
        f"Wrote {args.output}",
        file=sys.stderr,
    )
    for check_id, calls in result["summary"]["checks_incomplete"].items():
        print(f"WARNING: {check_id} is incomplete - failed during collection: {'; '.join(calls)}", file=sys.stderr)
    comparison = result["summary"]["securityhub_comparison"]
    if comparison["available"]:
        rows = comparison["rows"]
        differ = [r for r in rows if r["outcome"] in ("security_hub_only", "audit_only")]
        print(f"Security Hub CSPM comparison ({', '.join(comparison['regions'])}): "
              f"{sum(r['outcome'] == 'agree' for r in rows)} agree, {len(differ)} differ, "
              f"{sum(r['outcome'] == 'not_evaluated' for r in rows)} not evaluated by Security Hub.", file=sys.stderr)
        for r in differ:
            side = "Security Hub fails it" if r["outcome"] == "security_hub_only" else "only this audit fails it"
            print(f"  {r['check_id']} ({', '.join(r['controls'])}): {side}", file=sys.stderr)
    else:
        print(f"Security Hub CSPM comparison: not available. {comparison['reason']}", file=sys.stderr)
    if not result["summary"]["collection_errors_recorded"]:
        print("NOTE: this snapshot has no collection_errors (collected before the collector recorded them), "
              "so a failed API call can't be told from an empty result. Collect again to rule that out.",
              file=sys.stderr)
    s = result["summary"]
    ar = s["audit_result"]
    lower_rule = (", lower severities communicated to management" if ar.get("below_threshold") == "communicate"
                  else ", lower severities remediated or risk-accepted")
    print(f"Audit result: {ar['result']} (Critical through {ar['remediate_threshold']} must be remediated"
          + (lower_rule if ar["remediate_threshold"] != "Low" else "") + ")"
          + (": " + "; ".join(f"{n} {k}" for k, n in sorted(ar["blocking_counts"].items())) if ar["blocking"] else "")
          + f". {ar['communicated_to_management']} item(s) to communicate to management.", file=sys.stderr)
    if ar.get("conditions"):
        print(f"Conditions of the pass: {len(ar['conditions'])} finding(s) under remediation plans, due by "
              f"{max(c['target_date'] for c in ar['conditions'])}.", file=sys.stderr)
    if s["operating_regions"]:
        print(f"Operating regions: {', '.join(s['operating_regions'])} (from {info_path}); "
              f"{s['advisory_findings']} advisory finding(s) outside them.", file=sys.stderr)
    else:
        print("NOTE: no Operating Regions declared in engagement-info.md, so every collected region is treated "
              "as operating and resources_outside_operating_regions is skipped.", file=sys.stderr)
    for w in s["region_warnings"]:
        print(f"WARNING: {w}", file=sys.stderr)
    for w in result["summary"]["exceptions_warnings"]:
        print(f"WARNING: {w}", file=sys.stderr)
    for w in version_warnings(result["summary"]):
        print(f"WARNING: {w}", file=sys.stderr)


if __name__ == "__main__":
    main()

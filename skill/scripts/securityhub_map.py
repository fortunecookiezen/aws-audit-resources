"""Security Hub CSPM controls that test the same thing as each check.

Used by collect_aws_data.py, which collects Security Hub's findings for these
controls, and by run_checks.py, which compares them with the checks' results
(see compare_with_securityhub). Matching is by Security Hub's security
control ID, which is the same in every standard (CIS AWS Foundations
v1.2.0-v5.0.0, AWS Foundational Security Best Practices, and others), so no
CIS version mapping is needed.

Checks left out have no Security Hub control that tests the same thing:
default_vpc_exists, securityhub_enabled (Security Hub can't report itself
off), resource_policy_no_public_principal (Security Hub covers only some of
its resource types, separately), and resources_outside_operating_regions.

Where a check covers more than its controls (rds_backup_retention_7d also
checks clusters; RDS.11 checks instances only), the comparison notes it.
Recheck this mapping with docs/maintaining-check-mappings.md.
"""

SECURITYHUB_CONTROLS = {
    "root_mfa_enabled": ["IAM.9"],
    "root_hardware_mfa": ["IAM.6"],
    "root_no_access_keys": ["IAM.4"],
    "root_not_used_routinely": ["IAM.20"],
    "account_security_contact_registered": ["Account.1"],
    "iam_password_policy_length": ["IAM.15"],  # ggignore: a check name, not a secret
    "iam_password_policy_reuse": ["IAM.16"],  # ggignore: a check name, not a secret
    "iam_user_mfa_console_access": ["IAM.5"],
    "iam_credentials_unused_45d": ["IAM.22"],
    "iam_access_key_rotation_90d": ["IAM.3"],
    "iam_permissions_via_group_only": ["IAM.2"],
    "iam_no_full_admin_policy": ["IAM.1"],
    "iam_support_role_exists": ["IAM.18"],
    "s3_block_public_access": ["S3.1", "S3.8"],
    "s3_bucket_https_only": ["S3.5"],
    "s3_bucket_mfa_delete": ["S3.20"],
    "s3_bucket_logging_enabled": ["S3.9"],
    "cloudtrail_multi_region_enabled": ["CloudTrail.1"],
    "cloudtrail_log_file_validation": ["CloudTrail.4"],
    "cloudtrail_bucket_access_logging": ["CloudTrail.7"],
    "cloudtrail_kms_encryption": ["CloudTrail.2"],
    "vpc_flow_logs_enabled": ["EC2.6"],
    "sg_no_open_admin_ports_ipv4": ["EC2.53"],
    "sg_no_open_admin_ports_ipv6": ["EC2.54"],
    "sg_default_restricts_traffic": ["EC2.2"],
    "ec2_imdsv2_required": ["EC2.8"],
    "guardduty_enabled": ["GuardDuty.1"],
    "inspector_enabled": ["Inspector.1", "Inspector.2", "Inspector.4"],
    "access_analyzer_enabled": ["IAM.28"],
    "config_recorder_enabled": ["Config.1"],
    "cloudwatch_log_group_retention": ["CloudWatch.16"],
    "rds_instance_not_public": ["RDS.2"],
    "rds_storage_encrypted": ["RDS.3", "RDS.27"],
    "rds_backup_retention_7d": ["RDS.11"],
    "rds_deletion_protection": ["RDS.8", "RDS.7"],
    "rds_snapshot_not_public": ["RDS.1"],
    "dynamodb_pitr_enabled": ["DynamoDB.2"],
    "elasticache_encryption_at_rest": ["ElastiCache.4"],
    "elasticache_encryption_in_transit": ["ElastiCache.5"],
    "kms_cmk_rotation_enabled": ["KMS.4"],
    "secrets_rotation_enabled": ["SecretsManager.1"],
    "ebs_default_encryption": ["EC2.7"],
    "ebs_volume_encrypted": ["EC2.3"],
    "ebs_snapshot_not_public": ["EC2.1"],
    "ecr_image_scanning": ["ECR.1"],
    "ecr_tag_immutability": ["ECR.2"],
}

# Where a check and its controls don't cover the same resources or setting,
# so a disagreement may come from scope rather than a missed problem.
SCOPE_NOTES = {
    "rds_backup_retention_7d": "RDS.11 checks DB instances only; this check also checks clusters.",
    "ebs_volume_encrypted": "EC2.3 checks attached volumes only; this check also checks unattached ones.",
    "inspector_enabled": "Inspector.3 (Lambda code scanning) isn't compared; this check doesn't test it.",
    "elasticache_encryption_at_rest": "ElastiCache.4 checks replication groups only; this check also checks "
                                      "standalone clusters.",
    "elasticache_encryption_in_transit": "ElastiCache.5 checks replication groups only; this check also checks "
                                         "standalone clusters.",
}

ALL_CONTROL_IDS = sorted({c for ids in SECURITYHUB_CONTROLS.values() for c in ids})

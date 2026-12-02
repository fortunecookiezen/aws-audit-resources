# Engagement Information

Synthetic engagement for eval 4 (account 111122223333). Acme operates only
in us-east-1.

## Report Metadata

- Report Status: DRAFT
- Report Variant Note:
- Operating Regions: us-east-1
- Conditional Pass: Allowed
- Auditor Name: Example Auditor
- Auditor Title: Security Auditor
- Auditor Organization: Example Audit Co
- Auditor Contact: auditor@example.com
- Account/Engagement Owner: Acme Corp
- Primary Contact: Acme Security Team

## Testing Narrative

| Milestone | Date (YYYY-MM-DD) | By | Notes |
|---|---|---|---|
| Test Start | 2026-08-20 | Example Auditor | Collected with collect_aws_data.py --all-regions |
| Test Completion | 2026-08-20 | Example Auditor | |
| Findings Draft |  |  |  |
| Findings Review |  |  |  |
| Findings Completion |  |  |  |

## Auditor Observations

| Date (YYYY-MM-DD) | Observation | Recommendation |
|---|---|---|
| 2026-08-10 | GuardDuty was disabled in us-east-1 on 2026-08-10 and re-enabled on 2026-08-17 (CloudTrail). The change was made by ops-admin with an access key without MFA, and no approval was recorded. | Require recorded approval before changes to security services, and use MFA or short-lived credentials for administrative CLI work. |

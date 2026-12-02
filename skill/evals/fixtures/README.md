# Eval fixtures

Everything in this directory is **synthetic**. It was written for the skill's eval suite (`../evals.json`) and describes no real AWS account. It is checked in deliberately. The rule in `../../references/evidence-handling.md`, that real snapshots, findings and reports never enter this repo, doesn't apply to it.

- **Account IDs** are AWS's documentation placeholders (`111122223333`, `444455556666`, `777788889999`).
- **Names and contacts** (`acme-*` resources, people, `example.com` addresses) are invented.
- **Credentials:** there are none. ARNs, key IDs and dates have the right shape so the checks evaluate them, but nothing here is a working credential. `partial-iam-credential-report.csv` has the columns of an IAM credential report, so a secret scanner that matches on keywords near ID-like strings could flag it. It contains no keys or passwords.

| File | Used by | What it is |
|---|---|---|
| `sample-snapshot.json` | eval 0 (CIS) | A snapshot of the six core areas with common failures: root MFA off, root access key, a public bucket, open SSH, a single-region trail. |
| `wa-sample-snapshot.json` | eval 1 (Well-Architected) | A mostly healthy account with a few real gaps: RDP open to `::/0`, a stale key, virtual root MFA. |
| `partial-iam-credential-report.csv` | eval 2 (SOC 2) | An IAM credential report alone, to test reporting on partial data. |
| `soc2-extended-snapshot.json` | eval 3 (SOC 2) | The core sample plus every newer section: detection services, databases, KMS, secrets, EBS, ECR, SNS. |
| `soc2-regions-snapshot.json`, `engagement-info-regions.md` | eval 4 (SOC 2) | The extended snapshot collected from three regions, with us-east-1 declared the only operating region and stray resources in eu-west-1. |
| `soc2-passing-snapshot.json`, `exceptions-passing.json` | eval 5 (SOC 2) | The regions snapshot after remediation. It passes: two Lows are risk-accepted, one administrator is by design, the other regions hold only AWS defaults, and `acme-access-logs` receives the other buckets' access logs without logging itself (catalog footnote ¹²). |
| `soc2-conditional-snapshot.json`, `exceptions-conditional.json`, `engagement-info-conditional.md` | eval 6 (SOC 2) | Eval 5's passing account with one more ElastiCache replication group, `acme-sessions`, unencrypted at rest and in transit. Both Medium findings are risk-accepted with a remediation plan (ACME-517, due 2026-12-15), and the engagement allows a conditional pass, so the result is PASS WITH CONDITIONS. `engagement-info-conditional.md` also has one Auditor Observations row (GuardDuty turned off for a week without approval), printed in the report and letter. |
| `soc2-management-snapshot.json`, `engagement-info-management.md`, `management-evidence.json`, `evidence/management/` | eval 7 (SOC 2) | Eval 5's passing account (use `exceptions-passing.json`) with management evidence requested and Availability in scope. The snapshot adds the AWS Support plan (Basic or Developer) and ten CloudTrail change events, including a failed call, an AWS service event and `DisableSecurityHub` made with an access key without MFA. `evidence/management/change-sample-20260820.json` is the 6-change sample `management_evidence.py sample` drew from it (always including `DisableSecurityHub`). The evidence leaves ME-2 and ME-3 out of date (ME-3 against a policy period of 183 days), ME-5 and ME-9 not provided, and ME-6 partial (2 of 6 records); the result is still PASS. |

The later snapshots were derived from earlier ones by small, deliberate edits; check a new or changed fixture with `run_checks.py` against its eval's expectations. Keep everything here synthetic: never copy real collector output into this directory, even redacted.

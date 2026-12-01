# Documentation request: known exceptions and administrative access

Send this to the account/engagement owner before or at the start of an
audit (see `accepting-findings-process.md`, "Before the audit: request
documentation up front"). The goal is to capture what's *already known and
intentional* — centrally-managed root credentials, named admin roles,
anything else you'd otherwise discover as a false positive after the
report is written — so it can go into the exceptions file from the first
run instead of a correction pass. Before sending, delete this intro block
(the two paragraphs between the title and the horizontal line); the title
and everything below the line go to the account/engagement owner. Keep the instructions in *italics* in each
section, which tell the owner what to fill in and how.

When the completed response comes back, the auditor saves it as
`documentation-request-response.md` in the engagement directory (or
`.pdf` if returned signed), with its attachments under `evidence/` in the same
directory, then transcribes it into `exceptions.json` — see
`exceptions-and-exclusions.md`, "From the documentation request," for which
section maps to which field.

---

*Write every date in this document as YYYY-MM-DD (for example,
2026-10-08). Other formats such as 10-08-2026 are ambiguous between
countries and can't be transcribed into `exceptions.json`.*

## 1. Engagement information

| Field | Response |
|---|---|
| AWS Account ID(s) in scope | |
| Framework being audited (CIS / Well-Architected / SOC 2 / ISO 27001) | |
| AWS regions you operate in (comma-separated, e.g. us-east-1, us-east-2) | |
| Are other regions denied by an organization SCP? If yes: the policy ID, and output of `aws organizations describe-policy` and `list-targets-for-policy` from the management account, attached under evidence | |
| Requested by (auditor name) | |
| Request date (YYYY-MM-DD) | |
| Response due date (YYYY-MM-DD) | |
| Completed by (name, title) | |
| Response date (YYYY-MM-DD) | |

## 2. AWS Organizations root access management

*Root Access Management is the AWS Organizations feature that lets a
management account delete/disable a member account's root password, access
keys, and MFA devices entirely. If it's enabled for this account, say so
here — `run_checks.py` can otherwise only detect it automatically when the
audit role runs with management-account or delegated-admin privileges,
which most audits don't have.*

| Question | Response |
|---|---|
| Is this account part of an AWS Organization? | Yes / No / Unsure |
| If yes, is centralized Root Access Management (`RootCredentialsManagement`) enabled for this account? | Yes / No / Unsure |
| Who can independently confirm this from the Organizations management account (name, how to reach them)? | |
| Evidence attached: the file produced by running the auditor's `collect_root_management_evidence.sh` in AWS CloudShell in the Organizations management account. Without the script, attach `aws sts get-caller-identity` and `aws iam list-organizations-features` output from the same session, plus the date (YYYY-MM-DD) it was run. | |
| What is this account's expected root-credential review cadence, if root is *not* centrally managed (e.g. quarterly = 90 days, annual = 365 days)? | |
| Is there any legitimate, expected root-account usage (e.g. a documented break-glass procedure)? If so, describe it. | |

## 3. Known administrator / full-access roles and users

*List every IAM role, user, or group you already know holds
`AdministratorAccess` or an equivalent full-admin (`Action: *`,
`Resource: *`) policy, and why. Add rows as needed. An AWS-generated name
with a random suffix (an IAM Identity Center permission set role, a
CloudFormation StackSets execution role, etc.) should be given as a prefix
or pattern rather than the exact current name, since the suffix changes if
the role is recreated.*

*For Evidence, give something that shows the access is intended and
controlled: a runbook link, the IaC module that provisions the role, a
ticket documenting its creation, or — for an IAM Identity Center
permission set — who is assigned it. "It's always been like that" isn't
evidence. For the roles AWS services create (`OrganizationAccountAccessRole`,
`stacksets-exec-<hash>`, and IAM Identity Center `AWSReservedSSO_<name>_<hash>`
roles), cite the exact file names of the two files the auditor's
`collect_admin_role_evidence.sh` produces — one run in this account, one
in the Organizations management account — and summarize what they show
for that role (for example, "JoinedMethod CREATED; trust limited to
management account 111122223333", or "permission set assigned to group
Admins: 2 named users").*

| Role/user name or pattern | Policy held | Purpose / justification | Evidence | Owner / approver | Last reviewed (YYYY-MM-DD) | Review cadence |
|---|---|---|---|---|---|---|
| | | | | | | |
| | | | | | | |
| | | | | | | |

*Answer every row below, even if the answer is "None." A blank row is
treated as not answered, not as "none," so the auditor can tell an
overlooked category from one that doesn't exist in this account.*

| Category | Any in this account? (Yes — listed above / None) |
|---|---|
| IAM Identity Center (SSO) permission sets with admin access (`AWSReservedSSO_<name>_<hash>`) | |
| `OrganizationAccountAccessRole` (created automatically in every member account of an AWS Organization) | |
| CloudFormation StackSets execution roles (`stacksets-exec-<hash>`) | |
| CI/CD or infrastructure-as-code deployment roles (Terraform, CDK, etc.) | |
| Named break-glass / emergency-access roles | |
| Third-party vendor or MSP roles with broad access | |

## 4. Other known, already-accepted risks or compensating controls

*Anything else you know this audit is likely to flag, that's already been
reviewed and accepted for a specific reason — not limited to root or IAM
findings.*

*Name the specific resource (bucket, security group, VPC, user) where you
can, and give a date by which the acceptance should be reviewed again —
an accepted risk with no review date won't be recorded. Leave the last
column blank; the auditor fills it in.*

*For Current state, describe how the resource actually falls short today,
specifically enough that the auditor can check it against what the audit
finds. The acceptance covers that state only: if the audit finds something
worse, it isn't covered. Both dates must be YYYY-MM-DD; a Review-by
date in any other format can't be recorded. The first row is an
example; replace or delete it. If there are no other accepted risks,
write "None" in the first column of the first empty row — a section left
blank is treated as not answered.*

| Finding / control area | Resource(s) | Current state (how it falls short) | Compensating control or justification | Owner / approver | Approval date (YYYY-MM-DD) | Review-by date (YYYY-MM-DD) | Check ID *(auditor)* |
|---|---|---|---|---|---|---|---|
| *Example: S3 MFA Delete* | *`acme-tfstate-prod`, `acme-tfstate-dev`* | *MFA Delete disabled; versioning enabled* | *Object Lock (governance mode, 30-day retention); an SCP denies `s3:PutBucketVersioning` outside the deploy role* | *Jane Doe, Platform Lead* | *2026-10-01* | *2027-04-01* | |
| | | | | | | | |
| | | | | | | | |

*Optional, only where the engagement allows a conditional pass: for an
accepted risk above that you plan to fix, give the plan below. Each plan
must be due within 180 days of its approval.*

| Finding / control area (as above) | Remediation steps | Interim controls until then | Owner | Ticket (or "none") | Target date (YYYY-MM-DD) | Approved by | Approval date (YYYY-MM-DD) |
|---|---|---|---|---|---|---|---|
| | | | | | | | |

## 5. Information Security Policy

*Attach the organization's current, approved Information Security Policy
(or the policy document that governs keys, credentials and secrets). The
audit uses it to judge secrets that are rotated by hand instead of by
AWS Secrets Manager: each one passes if it has changed within the
rotation period the policy sets. Where the policy sets no period, the
audit uses 90 days for anything that holds an access key and 365 days
(annual) for other secrets.*

*Quote each rotation period from the policy with its section number, so
the auditor can find it. Leave a row blank if the policy doesn't cover
it, rather than writing what you do in practice: a period that isn't in
the policy isn't used.*

| Question | Response |
|---|---|
| Policy title and version | |
| Approval date (YYYY-MM-DD) and approver | |
| File name of the attached policy (under evidence) | |
| Rotation period for secrets and credentials in general, and the section that sets it | |
| Rotation period for access keys (IAM user access keys, and secrets holding a copy of one), and the section | |
| Any other periods for specific secrets or kinds of secret (for example vendor API tokens), with the secrets they cover and the section | |
| How manual rotation is done and recorded (runbook or procedure, owner) | |

## 6. Management evidence

*(Auditor: include this section only when the engagement requests
management evidence, a SOC 2 or ISO 27001 audit with `Management
Evidence: Requested` in `engagement-info.md`; otherwise delete it and
renumber the sections after it. For SOC 2, delete rows ME-8 and ME-9
unless Availability is in scope. See `management-evidence.md`. Attach the
change sample (`change-sample-<YYYYMMDD>.md`) for ME-6, or send it as soon
as the first snapshot is collected.)*

*These are the records that show your security processes operate. Attach
each one under `evidence/management/` and give its file name, and the date
of the record itself (when the review, test or approval happened, not
when you sent it). They don't affect the audit result; anything missing or
out of date is reported to management. If a record doesn't exist, write
"None" and say why, rather than sending a policy or procedure in its
place: the procedure for an access review isn't a record that one was
done.*

| ID | Record requested | File name (under evidence/management/) | Date of record (YYYY-MM-DD) | Owner | Notes |
|---|---|---|---|---|---|
| ME-1 | Approval and review record for the current Information Security Policy version: who approved it, and when it was last reviewed | | | | |
| ME-2 | The most recent risk assessment, and the record of its review | | | | |
| ME-3 | The most recent review of access to the AWS account: who reviewed it, when, what was found and what was changed. If your policy sets how often, give the section | | | | |
| ME-4 | Your review of AWS's current SOC 2 report (from AWS Artifact), with each complementary user entity control (CUEC) it lists mapped to your own control | | | | |
| ME-5 | The risk review of each third party with access to the AWS account (the vendor roles in section 3). If your policy sets how often, give the section | | | | |
| ME-6 | The change record (request, approval, and testing where applicable) for each change listed in the attached change sample. Fill in the sample's last column | *(see the change sample)* | | | |
| ME-7 | The incident response plan, its escalation contacts (including how AWS Support is engaged), and the record of its most recent test or tabletop exercise | | | | |
| ME-8 | The record of the most recent test restore of a production system from backup | | | | |
| ME-9 | The business continuity / disaster recovery plan, and the record of its most recent test | | | | |
| ME-10 | Records showing that everyone with access to the AWS account completed security awareness training in the last year | | | | |

## 7. Security and compliance contacts

| Role | Name | Contact |
|---|---|---|
| Account/engagement owner | | |
| Security contact | | |
| Compliance/audit contact | | |

## 8. Sign-off

By completing this document, I confirm the information above is accurate
to the best of my knowledge as of the response date, and understand that
items listed here will be recorded as explicit, attributed exceptions in
the audit's evidence package (not hidden from the report) — see
`exceptions-and-exclusions.md`, "What 'accepted' means in the output."

| | |
|---|---|
| Name | |
| Title | |
| Date (YYYY-MM-DD) | |

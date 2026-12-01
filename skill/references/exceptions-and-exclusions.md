# Exceptions: handling known false positives

A handful of the 49 automated checks can't tell the difference between "this
is genuinely wrong" and "this is exactly what a well-run account looks like,"
because the distinguishing fact isn't visible from the data `collect_aws_data.py`
can gather on its own. Three concrete cases:

1. **Root user has no MFA / no access keys / shows no recent activity, because
   AWS Organizations Root Access Management deleted its credentials
   entirely** — not because nobody bothered to set up MFA. `root_mfa_enabled`,
   `root_hardware_mfa`, `root_not_used_routinely`, and `iam_credentials_unused_45d`
   (for the root row only) can't tell these apart from raw
   `GetAccountSummary`/credential-report data; both cases produce identical
   values (`AccountMFAEnabled=0`, no password, no keys).
2. **`root_not_used_routinely` flags *any* recorded root activity, including a
   five-year-old initial account-setup login** — "used once at account
   creation, never since" and "used last week" look the same to a check that
   only asks "is there a non-empty `password_last_used` value," which is why
   this check now evaluates activity against a time window instead (default
   365 days) rather than ever/never.
3. **`iam_no_full_admin_policy` flags every attachment of an admin-wildcard
   policy identically**, whether it's a clearly-named `Administrator` or
   `OrganizationAccountAccessRole` that's supposed to hold `AdministratorAccess`,
   or a mystery role nobody can explain.

None of these are fixed by silently special-casing them in the check logic —
that would hide a real problem just as easily as a false one. Instead, `run_checks.py`
takes an optional `--exceptions <file>.json` that makes the auditor's judgment
call explicit, attributable, and visible in the output rather than invisible.

## What's auto-detected vs. what needs attestation

`collect_aws_data.py` tries to determine whether root credentials are
centrally managed by calling `iam:ListOrganizationsFeatures`. That call only
succeeds from the AWS Organizations **management account** or an account
delegated as IAM's trusted administrator — `AccountNotManagementOrDelegatedAdministrator`
otherwise. Most audits run from inside the **member account being audited**,
where that's expected to fail, not a bug to chase. When it does succeed, the
result is captured in the snapshot's `organization.root_credentials_management_enabled`
field and `run_checks.py` uses it automatically — no exceptions file needed.

When it can't be auto-detected, confirm it out-of-band and record that
confirmation in the exceptions file. The preferred evidence is the file
written by `scripts/collect_root_management_evidence.sh`, run in AWS
CloudShell in the management account: it records when it ran, who ran it
(`sts get-caller-identity`) and the result (`iam list-organizations-features`)
in one file. A screenshot of the Organizations console's root access
management page is a weaker fallback; it needs to show the date and the
signed-in identity. The collector also records
org membership itself (`organization.in_organization`, `organization.organization_id`,
`organization.management_account_id`) from `organizations:DescribeOrganization`,
which *is* callable from a member account — useful context for deciding
whether it's worth asking the management-account owner to check.

`iam_no_full_admin_policy`'s per-role/user enumeration needs `collect_aws_data.py`
to have run with the `attached_role_names`/`attached_user_names`/`attached_group_names`
fields it now records for every admin-wildcard policy — a snapshot collected
before this feature existed just won't have that data, and the check falls
back to its original per-policy (not per-principal) evaluation, which cannot
be excepted. Re-collect to get attachment-level data if you need to except a
specific role.

Inline admin grants are also only evaluated in snapshots that have
`iam.inline_policies`, which `collect_aws_data.py` records from this version
on. A snapshot without it can't show an inline `*:*` policy at all, so
re-collect before relying on a clean `iam_no_full_admin_policy` result. For an
inline grant, an `accepted_admin_principals` rule with `match: "arn"` is
matched against the principal's ARN (for an attached managed policy, against
the policy's ARN).

## A claim is corroborated, never just trusted

Neither an auto-detected result nor an attestation is applied on its own
authority. Before any of the five root-management-related checks (listed
above) resolve to `"pass"` because of it, `run_checks.py` independently
verifies, from the collected data itself, that root genuinely has no usable
sign-in path: no console login profile (password), no access keys, and no
MFA device. This is what a centrally-managed root user should actually look
like — the claim is a statement of *why* that's true, not a replacement for
checking that it is.

If a claim exists but the data disagrees — for example, an attestation says
root credentials are centrally managed, but the snapshot shows root still
has an active access key — the exception is **not** applied. The affected
check falls through to its normal evaluation logic exactly as if no
exceptions file had been passed at all, and the discrepancy itself is
appended to that finding's evidence in plain language, so it surfaces as a
loud, specific, actionable discrepancy rather than either a false pass or an
unexplained fail. Typical causes: the attestation is stale (management was
turned on after this account's root already had a key), someone later
created root credentials despite management being on, or the attestation
was simply wrong. Either way, treat it as something to investigate before
re-running with a corrected (or removed) exceptions file — see
`accepting-findings-process.md` for how to track that down.

## File format

```json
{
  "root_credentials_centrally_managed": {
    "attested": true,
    "attested_by": "jamesp",
    "attested_date": "2026-10-07",
    "note": "Confirmed via the Organizations management account: iam:ListOrganizationsFeatures shows RootCredentialsManagement enabled for org o-xxxxxxxxxx."
  },
  "root_routine_use_window_days": 180,
  "root_break_glass_events": [
    {
      "signed_in_at": "2026-10-20T14:03:11Z",
      "performed_by": "Jane Doe, Platform Lead",
      "reason": "Restored administrator access after the only admin user was locked out.",
      "approved_by": "John Roe, CTO",
      "approved_date": "2026-10-21",
      "evidence": "evidence/root-signin-20261020.json",
      "sha256": "<sha256 of the evidence file>",
      "note": "CloudTrail ConsoleLogin and the session's IAM calls; the session made no other changes."
    }
  ],
  "manual_rotation": {
    "policy": {
      "title": "Example Corp Information Security Policy",
      "version": "3.0",
      "approved_date": "2026-03-01",
      "document": "evidence/policies/information-security-policy-v3.0.pdf",
      "sha256": "<sha256 of the policy document>"
    },
    "max_age_days": 365,
    "access_key_max_age_days": 90,
    "rules": [
      {
        "resource": "^vendor/",
        "max_age_days": 180,
        "source": "section 7.3.2, third-party API credentials"
      }
    ]
  },
  "accepted_admin_principals": [
    {
      "match": "name",
      "pattern": "^OrganizationAccountAccessRole$",
      "note": "AWS-created cross-account management role; expected to hold AdministratorAccess."
    },
    {
      "match": "name",
      "pattern": "(?i)break.?glass",
      "note": "Documented emergency-access role per <internal runbook link>."
    }
  ],
  "accepted_findings": [
    {
      "check_id": "s3_block_public_access",
      "resource": "^www-example-com$",
      "note": "Static website bucket; public read is its purpose. Only s3:GetObject is public; writes are limited to the deploy role. See evidence/www-bucket-policy.json.",
      "approved_by": "Jane Doe, Platform Lead",
      "approved_date": "2026-10-08",
      "review_by": "2027-04-08"
    }
  ],
  "verified_values": [
    {
      "check_id": "cloudtrail_bucket_access_logging",
      "resource": "example-org-trail-bucket",
      "value": false,
      "verified_by": "jamesp",
      "verified_date": "2026-10-13",
      "evidence": "evidence/example-org-trail-bucket-logging-20261013T175842Z.json",
      "sha256": "<sha256 of the evidence file>",
      "note": "aws s3api get-bucket-logging --query LoggingEnabled run in the management account 111122223333 (caller identity in the file) returned null."
    }
  ],
  "region_deny_scp": {
    "attested": true,
    "attested_by": "jamesp",
    "attested_date": "2026-10-14",
    "policy_id": "p-examplescp1",
    "denied_regions": "all_non_operating",
    "note": "aws organizations describe-policy --policy-id p-examplescp1 run in the management account: denies all actions when aws:RequestedRegion is not us-east-1 or us-east-2, exempting global services; attached to the OU containing this account. See evidence/region-deny-scp-20261014.json."
  }
}
```

All eight top-level keys are optional — include only what applies to this
account. An auto-detected `root_credentials_management_enabled: true` in the
snapshot takes precedence over `root_credentials_centrally_managed` here, so
you don't need this block at all when the collector could confirm it itself.

- **`root_credentials_centrally_managed.attested`** — set `true` only after
  independently confirming it (see above), not on the auditee's say-so alone.
  `attested_by` is the person who did that independent confirmation (usually
  the auditor, or the management-account owner who ran the check);
  `attested_date` is when, as `YYYY-MM-DD` — required: `run_checks.py`
  doesn't apply an attestation whose `attested_date` is missing or in any
  other format, and prints a `WARNING:` saying so. Record the account owner's sign-off, if separate,
  in `note` along with the evidence it rests on. All three are carried
  verbatim into the finding's evidence so the report shows who made the call
  and why.
- **`region_deny_scp`** — an organization SCP that denies the regions the
  client doesn't operate in. Only meaningful when `engagement-info.md`
  declares Operating Regions: outside them, region-level controls (GuardDuty,
  Security Hub, Inspector, Access Analyzer, Config, EBS encryption by default)
  and the AWS-created default VPC and security groups are Informational advisories, and
  this attestation turns those advisories into passes for the regions it
  covers. A member account's audit role can't read SCPs, so confirm the policy
  from the management account (`aws organizations describe-policy` and
  `list-targets-for-policy`) and keep that output under `evidence/`.
  `denied_regions` is `"all_non_operating"` or a list of region names;
  `attested_by`, `attested_date` (`YYYY-MM-DD`), `policy_id` and `note` are
  required, or it isn't applied and `run_checks.py` prints a `WARNING:`. Like
  the root attestation, it's corroborated against the collected data: in a
  region where `resources_outside_operating_regions` found resources, the SCP
  evidently doesn't stop them (they may predate it), so that region's
  advisories stay and their evidence says why. The attestation never affects
  `resources_outside_operating_regions` itself.
- **`root_routine_use_window_days`** — integer; default `365`. Root activity
  (password sign-in or access-key use) older than this is not treated as
  "routine use." Lower it (e.g. `180`) for a stricter review, or if your audit
  cadence is more frequent than annual.
- **`root_break_glass_events`** — root sign-ins within the review window
  that were documented emergency use, the purpose root is kept for. Only
  `root_not_used_routinely` reads it. The credential report records only
  root's *last* sign-in, so an entry applies only when its `signed_in_at`
  is exactly that `password_last_used` timestamp (copy it from the
  credential report or the CloudTrail `ConsoleLogin` event, with its time
  zone, e.g. `2026-11-16T02:07:04Z`). If root signs in again, the entry
  stops matching, the check fails, and `run_checks.py` prints a `WARNING:`
  saying so. It covers the password sign-in only: recent root access-key
  use still fails. All seven fields other than `note` are required, or the
  entry isn't applied and a `WARNING:` says why:
  - `performed_by` — who used root; `reason` — why it was needed.
  - `approved_by`, `approved_date` (`YYYY-MM-DD`) — who authorized or
    reviewed the use afterwards (the account/engagement owner).
  - `evidence`, `sha256` — a file under `evidence/` showing the session:
    the CloudTrail `ConsoleLogin` event and what the session did. Its path
    is relative to the exceptions file, and `run_checks.py` hashes it.
  - `note` — optional; what the evidence shows.

  A matched finding becomes `"accepted"` with the acceptance kind
  `documented_break_glass`. Like an administrator by design, it doesn't
  block a passing audit result, and the report and management letter list
  it under "Documented root break-glass use" for management to confirm.
  Review the evidence before adding an entry: a session that did more than
  the emergency required is routine use, whatever it's called.
- **`manual_rotation`** — documented manual rotation for Secrets Manager
  secrets that don't rotate automatically (`secrets_rotation_enabled`).
  It rests on the organization's Information Security Policy, collected
  with the documentation request (§5) and kept under `evidence/policies/`.
  With a valid block, a secret without automatic rotation passes when its
  `last_changed` date, as collected, is within its rotation period, and
  fails when it's older; the evidence names the period and where it comes
  from. The period is the first that applies:
  1. a `rules` entry whose `resource` regex (anchored with `^`, matched
     against the finding's resource, e.g. `vendor/github-token (us-east-2)`)
     matches. `max_age_days` and `source` (the policy section) are required;
  2. for a secret whose name or description looks like an access key
     (`AccessKey`, `access_key`, `secret access`, an `AKIA…` key ID, `aws
     credentials`), `access_key_max_age_days`, or **90** if the policy sets
     none;
  3. `max_age_days`, or **365** (annual) if the policy sets none.

  `policy` needs `title`, `approved_date` (YYYY-MM-DD), `document` (path
  relative to the exceptions file) and `sha256`; `version` is optional.
  `run_checks.py` hashes the document, and doesn't apply the block if any
  of this is missing or the hash doesn't match, with a `WARNING:` saying
  why. Periods are whole days. Set `max_age_days` and
  `access_key_max_age_days` only from what the policy says. This isn't a
  risk acceptance: a secret passes or fails on its own date. A secret that
  was recreated rather than changed also gets a new `last_changed`, which
  counts as rotation.
- **`accepted_admin_principals`** — list of match rules. `match` is `"name"`
  (role/user name, the common case) or `"arn"`. `pattern` is a Python regex,
  matched with `re.search` (so `^...$` anchors if you want an exact match,
  omit them for a substring/pattern match). The first matching rule wins;
  order doesn't otherwise matter. `note` is required in spirit even though
  not enforced — it's what shows up next to the finding in the report, and an
  empty justification defeats the point of making this explicit.
- **`accepted_findings`** — list of rules that accept one specific failing
  finding (or a reviewed family of them) for any other check. All six fields
  are required, and a rule missing any of them is not applied:
  - `check_id` — exactly as in `check-catalog.md` / `findings.json`.
  - `resource` — a Python regex matched with `re.search` against the
    finding's `resource`. It must start with `^`, and can't match an empty
    string (so `^.*` is refused). Use `^...$` for a single resource; a prefix
    such as `^sandbox-` only for a family the owner actually reviewed.
  - `note` — why it's acceptable: the compensating control or business
    reason, citing the evidence under `evidence/`.
  - `approved_by`, `approved_date` — who accepted the risk and when (the
    account/engagement owner, per `accepting-findings-process.md`).
    `approved_date` is `YYYY-MM-DD`; a rule with any other format is
    refused.
  - `review_by` — `YYYY-MM-DD`, required; a rule with any other format
    (including `20270401` or `04/01/2027`) or an impossible date is
    refused. After this date the rule stops applying: the
    finding goes back to `"fail"` with an "acceptance expired" note. Expiry
    is judged against the snapshot's `collected_at`, so re-running the same
    snapshot always gives the same result.
  - `remediation_plan` — optional: an approved, dated plan to fix what
    this rule accepts. With `- Conditional Pass: Allowed` in
    `engagement-info.md`, a matched finding at the Pass Criteria severity
    (Medium by default; never Critical or High) whose plan isn't overdue
    is a *condition* of the pass instead of a blocker, and the result is
    PASS WITH CONDITIONS when nothing else blocks. All seven fields are
    required: `target_date`, `owner`, `ticket` (write `none` if there
    isn't one), `steps` (what will be done), `interim_controls` (what limits
    the risk until then, described; no evidence file is needed),
    `approved_by` and `approved_date`. `target_date` must be no more than
    180 days after `approved_date` and no later than the rule's
    `review_by`. A plan that fails any of this isn't applied, and a
    `WARNING:` says why; the acceptance itself still is. Once the
    snapshot's collection date is past `target_date`, the plan is overdue
    and the finding blocks again ("remediation plan overdue"). Without the
    engagement setting, a plan is recorded and shown but the finding still
    blocks. Example:

    ```json
    "remediation_plan": {
      "target_date": "2027-03-31",
      "owner": "Jane Doe, Platform Lead",
      "ticket": "OPS-1234",
      "steps": "Upgrade to Redis 7.1; enable in-transit encryption in preferred mode; move clients to TLS; switch to required; restore into a new at-rest-encrypted group and cut over.",
      "interim_controls": "No public endpoint; port 6379 allowed only from the app tier's security group.",
      "approved_by": "John Roe, CTO",
      "approved_date": "2026-12-05"
    }
    ```

  Only `"fail"` findings change; a `"pass"` is never touched, and severity
  and the original evidence are kept, with the acceptance appended. These
  checks can't be accepted this way, because they have their own, stricter
  mechanism: `root_mfa_enabled`, `root_hardware_mfa`, `root_no_access_keys`,
  `root_not_used_routinely` and the root row of `iam_credentials_unused_45d`
  (use `root_credentials_centrally_managed`, or `root_break_glass_events` for
  a documented emergency sign-in), and `iam_no_full_admin_policy`
  (use `accepted_admin_principals`).

  `run_checks.py` prints a `WARNING:` line, and records the same text in
  `summary.exceptions_warnings` in `findings.json`, for every rule that is
  invalid, refused, expired, matches nothing (the resource may have been
  renamed or deleted), or matches every resource of its check. Read these on
  every run: a rule that silently stops matching looks resolved in the
  exceptions file while the finding fails again in the report.

- **`verified_values`** — values the audit role can't read, confirmed
  from evidence collected in the account that owns the resource. The usual
  case is an organization trail's bucket in the management or log archive
  account: asking that account to grant an engagement's audit role
  `s3:GetBucketLogging` is often unreasonable, and the auditor (or the
  bucket's owner, with the auditor watching) can run the read directly
  instead. Only `cloudtrail_bucket_access_logging` takes verified values;
  `resource` is the bucket name. All eight fields are required:
  - `value` — `true` (logging on) or `false` (logging off). For a bucket
    with logging off, `get-bucket-logging` prints nothing, so collect it as
    `aws s3api get-bucket-logging --bucket <bucket> --query LoggingEnabled
    --output json`, which prints `null`, with `aws sts get-caller-identity`
    in the same file so it shows which account and role ran it.
  - `verified_by`, `verified_date` — who ran it and when (`YYYY-MM-DD`).
    Evidence more than 30 days from the snapshot's `collected_at` is not
    used; collect it again.
  - `evidence`, `sha256` — the file's path relative to the exceptions file,
    and its SHA-256. `run_checks.py` hashes the file and doesn't apply the
    entry if it's missing or doesn't match.
  - `note` — what was run, where, and what it returned.

  A value is only filled in where the collector left it unknown; one the
  collector read always wins, and an entry that disagrees with it is
  reported. The check then evaluates the value like any other (a bucket
  with logging off fails), the finding's evidence says it was verified out
  of band and by whom, and the failed collection call it covers no longer
  marks the check incomplete. The report's collection errors table shows
  which evidence file covered each call. This is not an acceptance: it
  supplies a fact, and the finding passes or fails on it.

## From the documentation request

How each section of a completed `documentation-request-template.md`
response (saved as `documentation-request-response.md` in the engagement
directory) becomes `exceptions.json`:

| Template section | `exceptions.json` |
|---|---|
| §2 Root Access Management = **Yes**, *and* independently confirmed (see "What's auto-detected vs. what needs attestation") | `root_credentials_centrally_managed`: `attested: true`; `attested_by` = the person identified in the evidence's caller identity (the `caller_identity.Arn` session name in `collect_root_management_evidence.sh` output) — **not** the "who can independently confirm" contact in the response, which is only who to ask; `attested_date` = the date the evidence was collected (`collected_at`, as YYYY-MM-DD); `note` citing the evidence file under `evidence/` and the owner's sign-off. If the evidence doesn't show who ran the check and when, or `organizations_features` doesn't list `RootCredentialsManagement`, leave the block out and follow up. |
| §2 legitimate root usage, when the response names a specific break-glass sign-in within the review window | One `root_break_glass_events` entry, after confirming the sign-in from CloudTrail: `signed_in_at` = the credential report's `password_last_used`; `performed_by` and `reason` from the response and the evidence; `approved_by` / `approved_date` = the account/engagement owner who authorized it; `evidence` / `sha256` = the file showing the `ConsoleLogin` event and the session's activity. A description of the break-glass policy alone, with no specific sign-in and evidence, isn't transcribed. |
| §2 root-credential review cadence | `root_routine_use_window_days` (quarterly → `90`, semi-annual → `180`, annual → `365`). Omit for the default of 365. |
| §3 each admin role/user row | One `accepted_admin_principals` entry. Name or pattern → `pattern` (anchor exact names with `^...$`; use a prefix pattern such as `^AWSReservedSSO_AdministratorAccess_` for AWS-generated suffixes). Purpose / justification, Evidence, owner/approver, and last-reviewed → `note`. A row with no evidence isn't transcribed until the owner supplies it. For `OrganizationAccountAccessRole`, `stacksets-exec-<hash>` and `AWSReservedSSO_<name>_<hash>` roles, the evidence is `collect_admin_role_evidence.sh` output from both the member and management accounts, checked as described in `accepting-findings-process.md`. Matching is by name only, so a prefix like `^stacksets-exec-` would also accept a hand-made role with that prefix: when an account has a single such role, prefer its exact name (`^stacksets-exec-<hash>$`), which fails visibly if the role is recreated, over a prefix that has to be re-checked against trust policies on every re-audit. Every row of the category checklist below the table must be answered; a blank row is a question to send back, not a "None." |
| §4 "None" | Nothing to transcribe. A §4 left entirely blank is a question to send back, not a "None." |
| §4 each other accepted-risk row | One `accepted_findings` entry. The auditor fills in **Check ID** and the resource pattern from `findings.json` / `check-catalog.md`; Current state, then Compensating control or justification → `note` (e.g. "MFA Delete disabled; versioning enabled. Object Lock …"), after checking the stated state against `findings.json` — if a matched resource is in a worse state than described, leave it out of the rule; Owner / approver → `approved_by`; Approval date → `approved_date`; Review-by date → `review_by`. A row about a root or admin-policy finding belongs in §2 or §3 instead. A row with no review-by date, or for a risk nobody can explain, isn't transcribed — see "What not to accept." |
| §1 regions you operate in | Not `exceptions.json`: copy to `Operating Regions` in `engagement-info.md`. |
| §1 region-deny SCP = **Yes**, *and* the attached `describe-policy` / `list-targets-for-policy` output shows a deny on `aws:RequestedRegion` that covers this account | `region_deny_scp`: `attested: true`; `policy_id` from the output; `denied_regions` = `"all_non_operating"` when the policy allows only the operating regions, else the list it denies; `attested_by` and `attested_date` = who ran those commands and when; `note` citing the evidence file. A policy that exempts this account's OU, or allows more regions than the declared operating ones, is a question to send back, not an attestation. |
| §4 remediation plan table (only when the engagement allows a conditional pass) | A `remediation_plan` block inside the matching `accepted_findings` rule, field for field. Check that the target date is within 180 days of approval and no later than the rule's `review_by`, and that the steps would actually fix the finding. A plan for a Critical or High finding isn't transcribed: those can't be conditions. |
| §5 Information Security Policy, when the policy document is attached | `manual_rotation`: `policy` = title, version, `approved_date` (YYYY-MM-DD), `document` (its path under `evidence/policies/`) and its `sha256`; `max_age_days` = the general period, `access_key_max_age_days` = the access-key period, each only if the policy sets one (check the quoted section in the document itself); one `rules` entry per specific period, with `source` naming the section. A period that's only described in the response, not found in the policy, isn't transcribed. No attached policy means no `manual_rotation` block: secrets without automatic rotation then fail. |
| §6 Management evidence (when requested) | Not `exceptions.json`: each row becomes an entry in `management-evidence.json`, with the document's path under `evidence/management/` and its `sha256` — see `management-evidence.md`. |
| §1 (other fields), §7, §8 (engagement info, contacts, sign-off) | Not transcribed. Contacts and dates belong in `engagement-info.md`; the sign-off stays in the saved response as the record of who approved the entries above. |

Check every row against "What not to accept" in
`accepting-findings-process.md` before transcribing it — a response row is a
request to accept, not an acceptance.

## What "accepted" means in the output

Findings this file resolves don't disappear. The root-management-related
checks (`root_mfa_enabled`, `root_hardware_mfa`, `root_no_access_keys`,
`root_not_used_routinely`, and the root row of `iam_credentials_unused_45d`)
become ordinary `"pass"` findings (centralization genuinely satisfies
the control's intent — a root user with no usable credentials at all is
arguably a stronger posture than a self-managed MFA device, not a weaker
one). An admin-principal match, or an `accepted_findings` rule, produces a separate `"accepted"` status, distinct
from both `"pass"` and `"fail"`: the underlying fact (this role really does
hold `AdministratorAccess`, or this bucket really is public) is still true and still shown, but it's now
labeled as a reviewed, deliberate decision rather than an open issue.
`run_checks.py`'s summary reports an `accepted` count alongside `passed`/`failed`
so this is visible at a glance, not just buried in the findings list. When
building the report (Step 4 of `SKILL.md`), give accepted findings their own
short section rather than folding them into either "Key Findings" or "Passing
Controls" — they're neither.

## Evidence handling

Keep the exceptions file you used for a given audit run alongside its
snapshot and findings in the engagement directory (see
`evidence-handling.md`) — it's part of what makes the report's judgment calls
reproducible and reviewable later, not a one-off input to discard.

## Related reference files

- **`accepting-findings-process.md`** — the governance process behind this
  file: who gets to accept a finding, what evidence they need before doing
  it, how a contradiction (above) gets investigated and resolved, and how
  accepted findings get reviewed and re-attested over time rather than
  accepted once and forgotten.
- **`documentation-request-template.md`** — a fill-in template to send the
  account/engagement owner *before* or at the start of an audit, so known
  admin roles, root-management status, and other expected exceptions are
  captured up front instead of discovered as false positives after the
  report is already written. Answers to it transcribe directly into this
  file's schema.

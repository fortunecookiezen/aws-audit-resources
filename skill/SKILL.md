---
name: aws-audit
description: Audits an AWS account's security configuration against CIS AWS Foundations Benchmark, AWS Well-Architected Security Pillar, SOC 2, or ISO/IEC 27001, and produces a Word document report. Use when the user asks to audit, assess, or review AWS account security — including requests mentioning CIS, Well-Architected, SOC2/SOC 2, ISO27001/ISO 27001, IAM hygiene, root account/MFA, S3 public access, CloudTrail/logging, or security group exposure.
---

# AWS Account Security Audit

Audits eleven technical areas of an AWS account's security posture — the six core areas (IAM, MFA, S3 bucket security, CloudTrail/logging, Security Groups/VPC exposure, root account protections) plus Detection & Monitoring (GuardDuty, Security Hub, Inspector, IAM Access Analyzer, AWS Config, log retention), Databases (RDS, DynamoDB, ElastiCache), Encryption & Secrets (KMS, Secrets Manager, EBS, resource policies), Containers (ECR) and Regional Footprint (resources outside the client's declared operating regions) — against one compliance framework at a time, and produces a Word document report of findings.

This skill lives inside the `aws-audit-resources` repository, alongside the IAM role templates (`cloudformation/`, `terraform/`) that provide the actual cross-account access the live-data path below uses. If you are working inside a checkout of that repo, the role templates referenced in Step 2 are at `../cloudformation/security-audit-role.yml` and `../terraform/security-audit-role/` relative to this skill directory.

**Before collecting any real account data**, create a per-engagement directory *outside* this repo — for example `~/audits/<client>/<account_id>-<YYYYMMDD>/`, referred to below as `$AUDIT_DIR` — as part of Step 1, and write `engagement-info.md`, `exceptions.json`, the snapshot, findings, and report there. Run the scripts from a checkout of this repo at a release tag or a known commit, and develop the tool in a different clone. (`audit-runs/` at this repo's root is gitignored as a backstop, so an engagement put there by mistake can't be committed, but it isn't the place for one.) See `references/evidence-handling.md` for the full lifecycle: the two trees, choosing a private engagement repository or an encrypted archive, and closing out the engagement with `scripts/archive_engagement.sh` once the report is final. Fixture data under `skill/evals/` is synthetic and exempt from this — it's checked in deliberately, see `evals/fixtures/README.md`.

## Step 1: Confirm framework and scope

Ask the user which framework to audit against if not already specified:
- **CIS** — CIS AWS Foundations Benchmark v7.0.0 (default if the user doesn't specify)
- **Well-Architected** — AWS Well-Architected Framework, Security Pillar
- **SOC2** — SOC 2 Trust Services Criteria (Common Criteria / Security category)
- **ISO27001** — ISO/IEC 27001:2022 Annex A

Confirm the scope is the eleven areas listed above. This skill does not audit load balancers, CloudFront, API Gateway, WAF, ACM, Lambda, Cognito, ECS/EKS workloads, Elastic Beanstalk, CI/CD services, Systems Manager, CloudFormation, EFS, CloudWatch metric-filter alarms, AWS Organizations governance, or other services outside those areas — if the user wants broader coverage, note that it's out of scope for this version rather than guessing at checks that don't exist yet.

Create the engagement directory and its `engagement-info.md` now, from this skill directory:
```bash
export AUDIT_DIR=~/audits/<client>/<account_id>-<YYYYMMDD>
mkdir -p "$AUDIT_DIR/evidence"
cp references/engagement-info-template.md "$AUDIT_DIR/engagement-info.md"
git -C "$AUDIT_DIR" init   # only if the evidence will live in a private engagement repository
git -C .. describe --tags --always --dirty   # should print the release tag you checked out, e.g. v0.1.0
```

The collector, `run_checks.py` and `build_report.py` record this tool version in the snapshot, the findings and the report appendix, and warn when it isn't an exact release tag (commits past a tag, `-dirty`, or `unknown` outside a git checkout) or differs between stages. Audit from a release checkout so those warnings don't appear.

If this account's expected exceptions aren't already known (centrally-managed root credentials, named admin roles, other pre-reviewed risks), send the account/engagement owner `references/documentation-request-template.md` now rather than waiting to correct false positives after the report is built — see `references/accepting-findings-process.md`. When it comes back, save it in the engagement directory as `documentation-request-response.md` (or the signed PDF, `documentation-request-response.pdf`), and put its attachments — `list-organizations-features` output, console screenshots, tickets — under `evidence/` there. The client's Information Security Policy (§5 of the request) goes under `evidence/policies/`, named with its version and approval date; record its SHA-256 when you save it, since `manual_rotation` in `exceptions.json` cites the file by hash. Then transcribe it into `exceptions.json` in the same directory, section by section, using the mapping in `references/exceptions-and-exclusions.md` ("From the documentation request"). `exceptions.json` is optional: if there are no exceptions, don't create it, and leave `--exceptions` off in Step 3.

For a SOC 2 or ISO 27001 audit, agree at kickoff whether to request **management evidence** — the records that show the organization's security processes operate (access reviews, risk assessment, vendor reviews, change records, incident response, training). It's on when `engagement-info.md` says `Management Evidence: Requested` (the template's default; blank it for CIS or Well-Architected), and for SOC 2 set `Trust Services Categories`. It never changes the audit result. Keep §6 of the documentation request when it's on, and follow `references/management-evidence.md`. Don't turn it on part way through an engagement.

Ask which AWS regions the client operates in, and record them as `Operating Regions` in `engagement-info.md` (e.g. `us-east-1, us-east-2`). Outside those regions, a missing detection service is an Informational advisory rather than a full finding, and any resource found there is reported under Regional Footprint whether or not it's otherwise compliant: a resource in a region nobody operates in needs an owner and an explanation. If the client can't say, leave it blank; every collected region is then treated as operating and Regional Footprint isn't evaluated. Either way, collect from every region (`--all-regions`) in Step 2, or strays can't be found. If the client denies unused regions with an organization SCP, ask for the policy and its targets from the management account (see `region_deny_scp` in `references/exceptions-and-exclusions.md`).

Fill in `engagement-info.md` with what's known (report status starts `DRAFT`, account/engagement owner, primary contact, operating regions; leave auditor fields blank if the auditor wants to fill those in directly rather than have them guessed). `scripts/build_report.py` reads this file for the report's cover-page author block, DRAFT/FINAL labeling, and Testing Narrative table — see Step 4 and `references/remediation-and-retesting.md`.

## Step 2: Get the account data

Every audit collects as the repo's read-only `<org_prefix>-CrossAccountSecurityAuditRole`, deployed from `cloudformation/security-audit-role.yml` (or the equivalent Terraform module) and assumed by the auditor. The snapshot comes from the collector run as that role (A), or, only when the auditor has nothing but exported files, from those files (B). The AWS MCP Server (C) runs alongside A as the same role, for follow-up questions while you work; it isn't a way to build the snapshot.

### A. Live AWS access via the repo's CrossAccountSecurityAuditRole (preferred when available)

This repo's `cloudformation/security-audit-role.yml` (or the equivalent `terraform/security-audit-role/` module) deploys a dedicated, read-only `<org_prefix>-CrossAccountSecurityAuditRole` into the target account specifically for this kind of review. It grants exactly four AWS-managed policies (`SecurityAudit`, `job-function/ViewOnlyAccess`, `AmazonInspector2ReadOnlyAccess`, `AWSSecurityHubReadOnlyAccess`) plus a narrow `SupplementalReadOnlyAccess` inline policy covering a handful of gaps those managed policies leave (notifications, IAM Access Analyzer, GuardDuty/Macie/Shield/WAFv2 describe-level access, CloudTrail's `ListEventDataStores`, billing/account contact visibility, `sts:GetCallerIdentity`, which `collect_aws_data.py` calls first to verify the assumed role before collecting anything else, and `organizations:DescribeOrganization`/`iam:ListOrganizationsFeatures`/`iam:ListEntitiesForPolicy` (`OrganizationsRootAccessContext` Sid), which let the collector detect AWS Organizations centralized root access management when run with the right privileges and enumerate which specific roles/users hold an admin-wildcard policy — see `references/exceptions-and-exclusions.md`). It does not grant write access to anything.

1. **If the role isn't deployed in the target account yet**, deploy it first — either:
   - `aws cloudformation deploy --template-file ../cloudformation/security-audit-role.yml --stack-name security-audit-role --parameter-overrides PrincipalAccountId=<centralized-account-id> TrustedPrincipalArnPattern=<sso-permission-set-arn-pattern> Owner=<owner-email> --capabilities CAPABILITY_NAMED_IAM`, or
   - the equivalent `terraform/security-audit-role/` module (see `terraform/README.md` for the module-call example).

   `RequireMFA` should stay `false` if the auditor signs in through IAM Identity Center (SSO) — Identity Center sessions never carry `aws:MultiFactorAuthPresent`, so `true` would lock every SSO user out of the role. See `cloudformation/README.md` for the full trust-policy rationale.

2. **Assume the role** from a session already authenticated in the trusted/centralized account (matching the pattern in `scripts/README.md`):
   ```bash
   export AUDIT_ROLE_ARN="arn:aws:iam::<target-account-id>:role/<org_prefix>-CrossAccountSecurityAuditRole"
   export AUDIT_SESSION_NAME="<auditor>-<YYYYMMDD>"   # e.g. jdoe-20261013 - see below
   eval $(aws sts assume-role --role-arn $AUDIT_ROLE_ARN \
     --role-session-name "$AUDIT_SESSION_NAME" | jq -r '.Credentials | "export AWS_ACCESS_KEY_ID=\(.AccessKeyId)\nexport AWS_SECRET_ACCESS_KEY=\(.SecretAccessKey)\nexport AWS_SESSION_TOKEN=\(.SessionToken)\n"')
   ```
   Alternatively, pass `--role-arn` directly to `collect_aws_data.py` (see below) and let it assume the role itself via `boto3.client('sts').assume_role(...)` rather than exporting credentials into the shell.

   Set the session name to who is collecting and when, not a generic name like `audit-session`. It becomes the last part of the session ARN, which `collect_aws_data.py` records as the snapshot's `caller_arn` and the report prints in its appendix as "Collected as:". It's also in every CloudTrail event the collector produces in the audited account, so the account owner can tie those API calls to a specific auditor and engagement. Use only letters, digits, underscores and `+=,.@-`, 2 to 64 characters. Record the role ARN and session name in the Test Start row of `engagement-info.md`'s Testing Narrative.

3. **Run the collector, writing into the engagement directory created in Step 1:**
   ```bash
   # Python >= 3.10 required. Use a venv rather than installing into the system/Homebrew Python.
   python3 -m venv .venv && source .venv/bin/activate
   # macOS: /usr/bin/python3 is Apple's 3.9, and it's often first on PATH, so name
   # Homebrew's Python explicitly instead (delete any .venv made with 3.9 first):
   #   /opt/homebrew/bin/python3 -m venv .venv && source .venv/bin/activate   # Intel Macs: /usr/local/bin/python3
   python3 --version   # inside the venv; must be 3.10 or newer
   pip install -r requirements.txt
   python3 scripts/collect_aws_data.py --all-regions -o "$AUDIT_DIR/snapshot.json"
   # or, to have the script assume the role itself instead of pre-exporting credentials:
   python3 scripts/collect_aws_data.py --all-regions --role-arn $AUDIT_ROLE_ARN --role-session-name "$AUDIT_SESSION_NAME" -o "$AUDIT_DIR/snapshot.json"
   ```
   The collector also records the account's AWS Support plan and the last 90 days of security-relevant changes from CloudTrail event history, for management evidence. When management evidence is requested, draw the change sample from the first snapshot and send it to the client (`scripts/management_evidence.py sample`, see `references/management-evidence.md`). Add `--no-change-events` to skip those lookups, for example on a retest that doesn't need a new sample.

### B. Exported files

If the user has already exported account configuration (from the AWS console, Config, or another tool), build a JSON file matching `collect_aws_data.py`'s output schema by hand — see the script's docstring and the field names referenced throughout `references/check-catalog.md` for what each check expects.

### C. AWS MCP Server (Agent Toolkit for AWS), as the audit role

The [Agent Toolkit for AWS](https://github.com/aws/agent-toolkit-for-aws) adds AWS's managed MCP server, which lets you query the account (`aws___run_script`) and search current AWS documentation (`aws___search_documentation`, `aws___read_documentation`, `aws___get_regional_availability`) while you review findings, check exceptions and write up results. Use it alongside A, signed as the same audit role. It doesn't replace the collector:

- **The snapshot comes only from `collect_aws_data.py` (A).** The MCP server's script sandbox can't run the collector (it blocks `boto3`, `os` and `sys`), and a snapshot assembled from MCP calls would differ from run to run, carry no tool version, and break retest diffs. If the collector can't be run, say so; don't build `snapshot.json` from MCP calls.
- **MCP results are working notes, not evidence.** Findings come from `run_checks.py` on the snapshot. When an MCP answer supports a finding, an exception or an attestation, collect that fact with the collector or an evidence script in `scripts/` (for example `collect_admin_role_evidence.sh`, `collect_region_deny_scp_evidence.sh`, `list_account_policies.sh`) and cite that file.

**Set it up** (once per engagement; the README's "Agent Toolkit for AWS (local installation)" section covers installing the toolkit and `uv`):

1. Add a profile for the audit role to `~/.aws/config`, with the same session name as the collector (`$AUDIT_SESSION_NAME`, `<auditor>-<YYYYMMDD>`), so CloudTrail ties MCP calls to the same auditor and engagement:
   ```ini
   [profile audit-<account_id>]
   role_arn = arn:aws:iam::<account_id>:role/<org_prefix>-CrossAccountSecurityAuditRole
   source_profile = <the auditor's Identity Center profile in the trusted account>
   role_session_name = <auditor>-<YYYYMMDD>
   region = <the account's primary operating region>
   ```
   The role's trust policy is checked when this profile assumes it, on the auditor's machine, as for the collector. If the role was deployed with `RequireMFA=true`, the profile also needs `mfa_serial`, and the MCP server can't prompt for a code; deploy with `RequireMFA=false` for Identity Center sign-in, as A.1 says.
2. Check the profile resolves to the audit role, not the auditor's own permission set:
   ```bash
   aws sts get-caller-identity --profile audit-<account_id>
   # Arn must be arn:aws:sts::<account_id>:assumed-role/<org_prefix>-CrossAccountSecurityAuditRole/<auditor>-<YYYYMMDD>
   ```
3. Add an MCP server for this engagement that signs with that profile, then restart the session so it loads. `AWS_REGION` sets the default region for API calls; the endpoint stays `us-east-1`:
   ```bash
   claude mcp add-json --scope local aws-audit-mcp '{"type":"stdio","command":"uvx","args":["mcp-proxy-for-aws@latest","https://aws-mcp.us-east-1.api.aws/mcp","--profile","audit-<account_id>","--metadata","AWS_REGION=<region>"]}'
   ```
   Use the package `mcp-proxy-for-aws`, as here, not `mcp-proxy-for-aws-cli` from AWS's MCP Server guide: as of December 2026 the `-cli` package fails to install without a `uv` cache. For an audit covering several accounts, add each account's audit-role profile after `--profile` (the first is the default); then pass `aws_profile` on each call. Don't add `--read-only`: it removes `aws___run_script`, which leaves no account access at all. The audit role is what keeps calls read-only. It needs no extra IAM permission to be used through the MCP server, and every call it makes is checked against the role's own policies.

**Before the first account query in a session,** confirm which identity the MCP server signs with: run `aws___run_script` with the one-line script `await call_boto3(service_name="sts", operation_name="GetCallerIdentity")`. The `Arn` in its `return_value` must be the audit-role session from step 2. If it's anything else (for example, a user-wide `aws-mcp` server signed with the auditor's own profile), stop and use only the audit-role server for this account.

**Writing queries:** `aws___run_script` runs a restricted Python. Import nothing; call AWS with `await call_boto3(service_name=..., operation_name=..., params=..., region_name=...)`. Operation names are PascalCase (`ListUsers`, not `list_users`), list and describe calls page through results automatically, dates come back as ISO strings, and `asyncio.gather` runs calls in parallel, for example across regions. The script's last expression comes back as `return_value` and anything it prints as `stdout`; both go into the conversation, so return counts and the specific items you need, not whole inventories.

**What the client sees:** in the account's CloudTrail, MCP calls show the audit-role session as the identity, with `aws-mcp.amazonaws.com` as `userAgent`, `sourceIPAddress` and `invokedBy`, rather than the auditor's IP address. Note in the Testing Narrative that follow-up queries were made through the AWS MCP Server as that session. A client can deny such calls with the IAM condition key `aws:ViaAWSMCPService` (in the role or an SCP). If MCP calls fail with access denied while the collector works, that's the likely reason; carry on without C. Use C only where the engagement allows AI-assisted processing of the client's configuration: everything it returns goes into the conversation.

## Step 3: Run the checks

```bash
python3 scripts/run_checks.py "$AUDIT_DIR/snapshot.json" \
  --framework cis -o "$AUDIT_DIR/findings.json"
# --framework ∈ {cis, well_architected, soc2, iso27001, all}
```

It reads `Operating Regions` from the `engagement-info.md` next to the snapshot (or `--engagement-info path`) and prints which regions it used; change that line, and run the checks again before building the report. This produces a findings list plus a summary (total findings, pass/fail/accepted counts, breakdown by severity, checks evaluated vs. skipped due to missing data, advisory findings outside the operating regions). If a data source is partial (e.g., only an IAM credential report, no S3/CloudTrail/EC2 data), checks that can't be evaluated are marked skipped rather than guessed at — be honest in the report about what wasn't checked rather than implying full coverage. A check whose data came partly from a failed API call (the snapshot's `collection_errors`, also printed as `[warn]` lines while collecting) is listed as incomplete: its results are missing whatever that call would have returned. Fix the cause and collect again rather than reporting on it. A region where AWS doesn't offer a service (the snapshot section's `not_offered`, and the summary's `services_not_offered`) isn't queried and has no findings for that service; the report lists these under Regions. Don't report a service as missing there.

A few checks (root MFA/access-keys/routine-use/unused-credentials, full-admin IAM policies) can produce false positives that aren't visible from the collected data alone — a root user with credentials centrally removed via AWS Organizations, or a deliberately-named admin role. Before treating those findings as real issues, check whether `--exceptions "$AUDIT_DIR/exceptions.json"` applies; see `references/exceptions-and-exclusions.md` for the file format and what it does (and doesn't) auto-detect, and `references/accepting-findings-process.md` for the process behind deciding what belongs in it:

```bash
python3 scripts/run_checks.py "$AUDIT_DIR/snapshot.json" \
  --framework cis --exceptions "$AUDIT_DIR/exceptions.json" \
  -o "$AUDIT_DIR/findings.json"
```

`exceptions.json` can also accept a specific failing finding for any other check (a public website bucket, an intentionally open port) through `accepted_findings` rules, which need an approver and a `review_by` date — see `references/exceptions-and-exclusions.md`. Read every `WARNING:` line `run_checks.py` prints (also saved in `summary.exceptions_warnings`): it flags rules that were refused, have expired, match nothing, or look too broad.

Where Security Hub CSPM is enabled, `run_checks.py` also compares each check with Security Hub's own findings for the controls that test the same thing (by Security Hub control ID, from any enabled standard; the mapping is in `scripts/securityhub_map.py`). It prints how many agree and differ, and lists each difference; the summary's `securityhub_comparison` has the resources behind each one. The comparison changes no finding and not the audit result, and the report shows it in an appendix. Investigate each difference before finalizing: a check that passes where Security Hub fails may have missed something, and a check that fails where Security Hub passes may be a false positive. Common innocent causes are scope (the comparison notes where a check and its controls cover different resources), a Security Hub evaluation older than the snapshot, and a finding suppressed in Security Hub. Record what you found in the auditor's notes.

## Step 4: Build the report

Build the Word report with `scripts/build_report.py`, from this skill directory, in the venv from Step 2 (if you used Step 2 B, create it as shown in Step 2 A.3 — `requirements.txt` includes the report builder's dependency):
```bash
python3 scripts/build_report.py "$AUDIT_DIR/findings.json"
# → $AUDIT_DIR/AWS_Security_Audit_<account_id>_<framework>_DRAFT.docx
```
It reads `engagement-info.md` from the same directory (and `snapshot.json`, if present, for regions and the collecting identity), and fails with a clear message if `engagement-info.md` is missing, has a `Report Status` other than `DRAFT`/`FINAL`, or is missing a Testing Narrative row. For a retest, add `--label retest-1` (and optionally `--variant-note "Retest 1 - post-remediation"`); if the data came from exported files (Step 2 B) rather than the collector, say so with `--data-source "..."`. Run `python3 scripts/build_report.py --help` for all options.

The report it produces has this structure:

1. **Cover page** — title, framework, a DRAFT/FINAL status banner and matching cover-table row, a confidentiality notice (no redistribution without the written permission of the document owners, the account/engagement owner and the auditor organization; it's also in every page footer and on the management letter), a "Prepared By" author block, and the Testing Narrative table (Test Start, Test Completion, Findings Draft, Findings Review, Findings Completion). All of this is sourced from `engagement-info.md` (see Step 1) — don't hand-write it per report. Every report is titled `DRAFT`, in the cover banner, the page header, and the output filename, until the explicit finalization step (Step 6); only `engagement-info.md`'s `Report Status` field changes that, and it changes all four at once.
2. **Executive Summary** — account(s) audited, framework, overall posture, headline numbers, and the **audit result** (PASS or NOT PASSING, also on the cover) with the pass standard it was measured against and what blocks a pass
3. **Key Findings** — the findings that prevent a pass (the audit result's blocking items), grouped by severity and check, with why each blocks, a count and up to five resources; every resource is in the remediation tracker. Checks that weren't fully evaluated are listed too, and, for a PASS WITH CONDITIONS, a Conditions of the pass table (each remediation plan, its interim controls, owner, ticket and due date)
4. **Accepted Findings** (only if `--exceptions` was used and produced any) — findings with status `"accepted"`: the underlying fact, who accepted it and why (from the exceptions file's `note`), and the matching rule. Keep these visibly separate from both Key Findings and Passing Controls — they're neither an open issue nor a clean pass, they're a reviewed, deliberate acceptance.
5. **Passing Controls** — brief list, so the report isn't only bad news
6. **Detailed Findings by Area** — one subsection per area, each finding with control reference(s) for the chosen framework, evidence, and remediation; advisories outside the operating regions are listed on one line per check
7. **Matters Communicated to Management** (only when there are any) — the auditor's observations from `engagement-info.md`'s Auditor Observations table (matters no check produces, such as a control turned off and back on between collections), risk-accepted findings below the remediation threshold (with approver and review date), administrators by design, and Informational findings: what management is told about rather than asked to fix
   When management evidence is requested, this section also lists the items that are missing, unverified or out of date.
8. **Management Evidence** (only when `engagement-info.md` requests it) — one row per item (ME-1 to ME-10) with its criteria, status, record date and document, then the ME-6 change sample with each change's record; informational, never part of the audit result
9. **Appendix: Resources Outside the Operating Regions** (only when there are any) — every such resource with its type, whether it's internet-exposed, and the other findings against it
10. **Appendix: Scope & Methodology** — which areas were in scope, which controls were evaluated vs. skipped (including the "manual/extended checks" list from `references/check-catalog.md`), data source used, date of collection, and whether an exceptions file was applied (and if so, note its presence in the evidence package per Step 3)

**The audit result.** `run_checks.py` decides it, so the report, letter and tracker agree. Under the default standard:
- Critical, High and Medium findings must be remediated and pass in a retest. Accepting one doesn't count.
- Low findings must be remediated or risk-accepted.
- Every applicable check must have been evaluated completely.
- Informational findings never block. These are advisories outside the operating regions, and Lows with no control in the audited framework.
- Administrators matched by `accepted_admin_principals` don't block either; they're by design.

`Pass Criteria` in `engagement-info.md` can move the threshold (see `references/check-catalog.md`, "Audit result"). Explain the standard to the client at kickoff, so nobody spends effort accepting a Medium that will still block.

Alongside the report, `build_report.py` writes a **management letter**, `AWS_Security_Audit_<account>_<framework>[_<label>]_management-letter_<STATUS>.docx`. It's addressed to the account/engagement owner and states the result, then lists the same matters as section 7, with an acknowledgement block for management to sign. File the signed copy in `$AUDIT_DIR` with the report.

It also writes the **remediation tracker**, `AWS_Security_Audit_<account>_<framework>[_<label>]_remediation-tracker.csv`: one row per failing or accepted finding, and one per resource outside the operating regions, each with a stable Tracker ID, plus blank Owner, Target date, Disposition, Ticket, Closed date, Closure evidence and Notes columns for the account owner to fill in. Hand it to whoever owns remediation; it's the engagement's record of how each finding was handled. Rebuilding never discards what they've entered. The filled-in columns, and any column they add, carry forward by Tracker ID from the existing tracker, or on a retest from the newest earlier tracker for the account (or `--previous-tracker path`). A row that no longer fails is marked Closed, citing the findings file and collection time that showed it. It's marked "Not re-verified" instead when its check couldn't run, and Reopened if it fails again after closing. The replaced file is kept as a timestamped `.bak.csv`. It contains resource IDs from the audited account, so it stays in `$AUDIT_DIR` like the rest of the evidence.

Write the report into the same `$AUDIT_DIR` as the snapshot and findings — once the audit is complete, that whole directory is the evidence package. Follow `references/evidence-handling.md` for what to do with it next (a private engagement repository or an encrypted archive, never this repo).

## Step 5: Remediate and retest

The audit doesn't end at the report. When findings get fixed, don't take anyone's word for it — re-collect fresh data and re-run the checks, and diff the new findings against the baseline rather than eyeballing the two summary counts (a fix and a regression can net out to the same pass/fail total). Full procedure, including when a full retest vs. a targeted one is appropriate and how to handle a finding that's real but doesn't map to the audited framework's controls, is in `references/remediation-and-retesting.md`. The mechanical diff itself is `scripts/diff_findings.py findings-baseline.json findings-retest.json`.

## Step 6: Finalize the report

A report only becomes `FINAL` through this explicit step — never by editing the cover page directly, and never automatically just because remediation activity has stopped. In short: confirm every open finding is either fixed-and-retested or formally accepted, and record the audit result. A FINAL report states its result either way: NOT PASSING is a legitimate final outcome, not a reason to hold the report back. Get the signed management letter, then fill in the last two Testing Narrative rows and any blank auditor fields in `engagement-info.md`, set `Report Status: FINAL`, and rebuild — the cover banner, page header, and output filename all flip from `DRAFT` to `FINAL` automatically from that one field. Keep every superseded `DRAFT` in the evidence package rather than deleting it. Full procedure is in `references/remediation-and-retesting.md`'s "Finalizing" section. Then close out the engagement — manifest, private repository or encrypted archive, restore check, and removing local copies — per `references/evidence-handling.md`, "Closing out an engagement."

## Reference files

- `references/engagement-info-template.md` — the per-engagement file format (copy to `engagement-info.md`) for author data, Report Status (DRAFT/FINAL), and the Testing Narrative table that `scripts/build_report.py` renders onto the report cover page
- `references/check-catalog.md` — master table of all 49 automated checks with cross-framework control IDs (including which checks are best-practice-only, with no control in a given framework); keep in lockstep with `run_checks.py`'s `CHECKS_META`/`CHECK_FUNCS` and `collect_aws_data.py`'s collectors when extending
- `references/cis-aws-foundations.md` — full CIS AWS Foundations Benchmark v7.0.0 control reference (36 controls, six core areas; the CIS IDs of the newer detection, database and encryption checks are listed in `check-catalog.md`, footnote ⁵)
- `references/well-architected-security.md` — AWS Well-Architected Security Pillar (SEC01–SEC08) mapping
- `references/soc2-mapping.md` — SOC 2 Trust Services Criteria (CC6.x/CC7.x) mapping
- `references/iso27001-mapping.md` — ISO/IEC 27001:2022 Annex A control mapping
- `references/evidence-handling.md` — where an engagement lives (outside the tool checkout) and what happens to it when it's done: a private engagement repository or an encrypted archive, and the close-out checklist that `scripts/archive_engagement.sh` supports
- `references/exceptions-and-exclusions.md` — the `--exceptions` file format: correcting root-account findings for AWS Organizations centralized root access management, a configurable root-reuse review window, marking named admin roles as a reviewed risk acceptance rather than an open finding, and how a root-management claim gets corroborated against the actual data before it's applied
- `references/accepting-findings-process.md` — the governance process behind the exceptions file: who can accept a finding, what evidence they need, how a claim/data contradiction gets investigated, and how accepted findings get reviewed over time
- `references/documentation-request-template.md` — fill-in template to request known exceptions (admin roles, root-management status, other pre-reviewed risks) from the account/engagement owner before the audit runs
- `references/management-evidence.md` — the records that show security processes operate (ME-1 to ME-10, SOC 2 and ISO 27001), how they're requested and recorded in `management-evidence.json`, the ME-6 change sample drawn from CloudTrail, and how they're reported (informational, never part of the result)
- `references/remediation-and-retesting.md` — the procedure for after the report ships: tracking remediation, re-collecting and re-running checks, diffing findings instead of trusting summary counts, and handling a real finding that doesn't map to the audited framework's controls (e.g. a region's default VPC)

## Scripts

- `scripts/collect_aws_data.py` — boto3 collector; supports `--profile`, `--role-arn`/`--role-session-name` (assume-role), `--regions`/`--all-regions` (every regional service is collected from these regions; use `--all-regions` for an audit, since the detection checks report each region that lacks the service and resources outside the operating regions can only be found where it looked), `-o/--output`; also records every enabled region and each S3 bucket's region
- `scripts/run_checks.py` — evaluates a snapshot against one framework; `snapshot.json --framework {cis|well_architected|soc2|iso27001|all} [--exceptions exceptions.json] [--engagement-info engagement-info.md] -o findings.json` (Operating Regions come from `engagement-info.md`, by default the one next to the snapshot)
- `scripts/build_report.py` — builds the Step 4 Word report from a findings file plus `engagement-info.md`; `findings.json [--label retest-1] [--variant-note "..."] [--data-source "..."] [--snapshot snapshot.json] [--engagement-info path] [--out-dir dir] [--previous-tracker tracker.csv] [--management-evidence management-evidence.json]`; also writes the remediation tracker CSV and the management letter
- `scripts/management_evidence.py` — management evidence: `sample snapshot.json -o evidence/management/change-sample-<YYYYMMDD>.json [--size 15]` draws the ME-6 change sample (writes a `.md` to send beside it); `check management-evidence.json --snapshot snapshot.json [--framework soc2] [--categories "Security, Availability"]` prints each item's status; `build_report.py` uses it
- `scripts/securityhub_map.py` — the Security Hub CSPM control IDs that test the same thing as each check, used by the collector (which collects Security Hub's findings for them) and by `run_checks.py`'s comparison
- `scripts/remediation_tracker.py` — writes the remediation tracker on its own (`build_report.py` calls it); `findings.json [-o tracker.csv] [--previous earlier-tracker.csv]`
- `scripts/collect_root_management_evidence.sh` — run in AWS CloudShell in the Organizations management account to record who confirmed centralized root access management, when, and the result, as one JSON file for `evidence/`; `[output-dir]`
- `scripts/collect_admin_role_evidence.sh` — evidence for the admin roles AWS services create: `member [role-name ...]` in the audited account (trust policies, attached and inline policies with documents, last use of `OrganizationAccountAccessRole`, `stacksets-exec-*`, `AWSReservedSSO_*` roles and every role a StackSet's stack created; `STACK_REGIONS` sets the regions searched), `management <member-account-id>` in the management account (how the account joined, StackSets trusted access, service-managed StackSets targeting it, Identity Center permission sets provisioned to it and who is assigned them); one timestamped JSON file per run for `evidence/`
- `scripts/collect_region_deny_scp_evidence.sh` — run in AWS CloudShell in the Organizations management account (or a delegated administrator) to record the SCPs that apply to the audited account through its OUs and the root, and whether any denies regions outside the operating regions, with a suggested `region_deny_scp` value for `exceptions.json`; `-a <account-id> -r <regions> [-o output-dir]`; one timestamped JSON file for `evidence/`
- `scripts/list_account_policies.sh` — run in the Organizations management account (or a delegated administrator) to record every organization policy that applies to each account (or one, with `-a`), including those inherited from its OUs and the root, with where each is attached, the effective policy for merged policy types, and the policy documents; covers every policy type enabled on the root, or those given with `-t`; `[-a account-id] [-t TYPE,...] [-o output-dir]`; one timestamped JSON file for `evidence/`
- `scripts/diff_findings.py` — compares a baseline and a retest findings.json per check/resource (not just summary counts) for the Step 5 remediation workflow; `findings-baseline.json findings-retest.json [-o diff.json]`

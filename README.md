# aws-audit-resources

Tools for auditing the security configuration of AWS accounts: a read-only cross-account audit role, and an audit skill that collects an account's configuration, evaluates it against CIS AWS Foundations Benchmark, AWS Well-Architected Security Pillar, SOC 2, or ISO/IEC 27001, and produces a Word report. The skill can be run by Claude or by hand.

This repository is public and holds only tooling. Audit evidence never goes in it — see [Where audit data lives](#where-audit-data-lives).

## What's here

- [`skill/`](skill/SKILL.md) - the audit skill: `SKILL.md` (the procedure), `scripts/` (collector, checks, report builder, archive script, and every script that writes evidence files), `references/` (framework mappings, check catalog, exceptions, retesting and evidence handling)
- [`cloudformation/`](cloudformation/README.md) - the CloudFormation template for the read-only cross-account audit role
- [`terraform/`](terraform/README.md) - a Terraform module that creates the same role
- [`cloudshell/`](cloudshell/README.md) - setup for using AWS CloudShell as an audit workstation
- [`scripts/`](scripts/README.md) - copy-and-paste AWS CloudShell commands for ad hoc audit work, each writing a human-readable report as markdown, text and JSON files to download or commit to a private engagement repository; scripts that write evidence files live in `skill/scripts/`
- `tag_release.sh` - tags a release of the tooling (maintainers; see [Releases](#releases))

## Requirements

- **AWS CLI** v2, and credentials that can assume the audit role in the target account (typically through IAM Identity Center)
- **Python 3.10 or newer**, in a virtual environment, with `skill/requirements.txt` installed (boto3, python-docx). On macOS, `/usr/bin/python3` is Apple's 3.9; use Homebrew's Python (see `skill/SKILL.md`, Step 2).
- **jq** - used by the evidence scripts and the role-assumption commands
- **git** - to check out a release; the scripts record its version in each snapshot, findings file and report
- **age** or **gpg** - only to close out an engagement into an encrypted archive (`brew install age`, or an existing GPG key)
- **Optional:** Microsoft Word or LibreOffice, to read and check the generated report (building it doesn't need either)
- **Optional:** [Claude Code](https://claude.com/claude-code), to run the audit as a Claude skill
- **Optional:** the [Agent Toolkit for AWS](#agent-toolkit-for-aws-local-installation), for read-only follow-up questions to the AWS account and AWS documentation lookups while you run the audit with Claude

## Running an audit

### 1. Deploy the audit role (once per account)

Deploy [`cloudformation/security-audit-role.yml`](cloudformation/README.md) or the [`terraform/security-audit-role/`](terraform/README.md) module into the account to be audited. It creates a read-only `<org_prefix>-CrossAccountSecurityAuditRole` that your identity can assume.

### 2. Get the tool at a release

```bash
git clone https://github.com/fortunecookiezen/aws-audit-resources.git
cd aws-audit-resources
git checkout v0.1.0              # the release you'll audit with
git describe --tags --always --dirty    # should print v0.1.0; the scripts record it in every run
```

Use this checkout only to run audits. Findings depend on the code as well as the account, so audit from a release, and develop the tool in a separate clone (see [Developing the tool](#developing-the-tool)).

### 3. Set up Python

```bash
cd skill
/opt/homebrew/bin/python3 -m venv .venv   # Homebrew on Apple silicon; python3 on Linux. Must be 3.10+
source .venv/bin/activate
pip install -r requirements.txt
```

### 4. Run the audit

**With Claude.** Make the skill available to Claude Code by linking it into your skills directory, then ask Claude to audit the account:

```bash
ln -s "$PWD" ~/.claude/skills/aws-audit   # run from the skill/ directory
```

A link, rather than a copy, keeps the skill at the checked-out release and lets it record the tool version. Claude follows `skill/SKILL.md`: confirming the framework, creating the engagement directory, the documentation request, collection, checks, the report, retests and finalizing.

**By hand.** Follow [`skill/SKILL.md`](skill/SKILL.md) step by step. In outline, from `skill/`:

```bash
export AUDIT_DIR=~/audits/<client>/<account_id>-<YYYYMMDD>    # outside this checkout
mkdir -p "$AUDIT_DIR/evidence"
cp references/engagement-info-template.md "$AUDIT_DIR/engagement-info.md"
# send references/documentation-request-template.md to the account owner,
# and transcribe the response into $AUDIT_DIR/exceptions.json

export AUDIT_ROLE_ARN=arn:aws:iam::<account_id>:role/<org_prefix>-CrossAccountSecurityAuditRole
export AUDIT_SESSION_NAME="<auditor>-<YYYYMMDD>"
python3 scripts/collect_aws_data.py --all-regions --role-arn "$AUDIT_ROLE_ARN" \
  --role-session-name "$AUDIT_SESSION_NAME" -o "$AUDIT_DIR/snapshot.json"
python3 scripts/run_checks.py "$AUDIT_DIR/snapshot.json" --framework soc2 \
  --exceptions "$AUDIT_DIR/exceptions.json" -o "$AUDIT_DIR/findings.json"
python3 scripts/build_report.py "$AUDIT_DIR/findings.json"
```

| Stage | Where it's described |
|---|---|
| Scope, engagement directory, documentation request | `SKILL.md` Step 1; [`documentation-request-template.md`](skill/references/documentation-request-template.md) |
| Collection | `SKILL.md` Step 2 |
| Checks and exceptions | `SKILL.md` Step 3; [`exceptions-and-exclusions.md`](skill/references/exceptions-and-exclusions.md), [`accepting-findings-process.md`](skill/references/accepting-findings-process.md) |
| Report | `SKILL.md` Step 4 |
| Remediation, retests, finalizing | `SKILL.md` Steps 5-6; [`remediation-and-retesting.md`](skill/references/remediation-and-retesting.md) |
| Close-out and archive | [`evidence-handling.md`](skill/references/evidence-handling.md), "Closing out an engagement" |

### 5. Close out the engagement

When the report is `FINAL`, archive the engagement and remove the local copies:

```bash
bash scripts/archive_engagement.sh "$AUDIT_DIR" --age-recipient <age public key> --out-dir <dir>
# or, for an engagement kept in a private git repository:
bash scripts/archive_engagement.sh "$AUDIT_DIR" --manifest-only
```

Then store the archive, test a restore, and record it in your engagement register, per [`evidence-handling.md`](skill/references/evidence-handling.md).

## Agent Toolkit for AWS (local installation)

The [Agent Toolkit for AWS](https://github.com/aws/agent-toolkit-for-aws) adds AWS's own skills and the managed **AWS MCP Server** to a coding agent such as Claude Code. The MCP server lets the agent search current AWS documentation and run read calls against an account (`aws___run_script` runs Python with AWS API access in a sandbox that AWS hosts, signed with your credentials).

The audit doesn't need it. The collector, the checks and the report work the same without it, and **the snapshot from `collect_aws_data.py` stays the record of the audit**. Use the toolkit alongside the skill for:

- follow-up questions while reviewing findings, such as "which principals can assume this role?" or "is this bucket's policy the reason it's public?";
- checking an exception the client claims, before you attest it;
- current AWS documentation, regional service availability and API details, when a check or a finding's wording depends on them.

Results from the MCP server are working notes, not evidence. When something it shows supports a finding or an exception, collect it with the collector or an evidence script in `skill/scripts/`.

Whether and how the skill itself should use the toolkit, with test results and effort estimates, is in [`docs/agent-toolkit-assessment.md`](docs/agent-toolkit-assessment.md).

### Install

1. **Prerequisites:** AWS CLI 2.35.0 or later (`aws --version`) and [uv](https://docs.astral.sh/uv/), which runs the MCP proxy:

   ```bash
   curl -LsSf https://astral.sh/uv/install.sh | sh    # or: brew install uv
   uvx --version
   ```

2. **Install the skills and the MCP server.** Either run AWS's setup wizard, which detects your coding agents, installs AWS's default skills into them and adds an `aws-mcp` server:

   ```bash
   aws configure agent-toolkit
   ```

   or, in Claude Code, install the `aws-core` plugin, which bundles the same skills and MCP server:

   ```text
   /plugin install aws-core@claude-plugins-official
   ```

3. **Verify:** `aws agent-toolkit list-available-skills --region us-east-1` lists AWS's skill catalog, and in Claude Code, `/mcp` shows `aws-mcp` as connected. (The Agent Toolkit service runs in `us-east-1`, whatever region you audit.)

### Point it at the audit role, not your own credentials

Both install routes sign MCP requests with your **default** AWS credentials, in every project. For an audit, sign them as the read-only audit role instead, so the agent can read what the collector reads and can change nothing, whatever it's asked to do.

1. Add a profile for the audit role to `~/.aws/config`, with the session name you'd use for the collector, so the account's CloudTrail shows who made each call:

   ```ini
   [profile audit-<client>]
   role_arn = arn:aws:iam::<account_id>:role/<org_prefix>-CrossAccountSecurityAuditRole
   source_profile = <your Identity Center profile>
   role_session_name = <auditor>-<YYYYMMDD>
   region = us-east-1
   ```

2. Add an MCP server for this checkout only (Claude Code's `local` scope) that signs with that profile. `AWS_REGION` sets the default region for API calls; the endpoint stays `us-east-1`:

   ```bash
   claude mcp add-json --scope local aws-audit-mcp '{"type":"stdio","command":"uvx","args":["mcp-proxy-for-aws@latest","https://aws-mcp.us-east-1.api.aws/mcp","--profile","audit-<client>","--metadata","AWS_REGION=us-east-1"]}'
   ```

   To work across several audited accounts, list more profiles after `--profile` (the first is the default); the agent then picks one per call.

   This uses the `mcp-proxy-for-aws` package, the one `aws configure agent-toolkit` installs. AWS's MCP Server guide shows `mcp-proxy-for-aws-cli` instead, which runs the same proxy, but as of December 2026 it fails to install on a machine without a `uv` cache ("No solution found when resolving tool dependencies").

3. If `aws configure agent-toolkit` or the plugin added a user-wide `aws-mcp` server, remove or disable it while auditing (`claude mcp remove aws-mcp -s user`, or turn it off in `/mcp`), so the agent can't fall back to your own credentials.

### Before using it on a client account

- **Data handling:** whatever the MCP server returns goes into the agent's conversation, the same as anything else Claude reads during the audit. Make sure the engagement allows AI-assisted processing of the client's configuration, and treat transcripts like the rest of the engagement's data (see [Where audit data lives](#where-audit-data-lives)).
- **Client controls:** AWS sets the IAM condition key `aws:ViaAWSMCPService` (and `aws:CalledViaAWSMCP`) on calls the MCP server makes, so a client can restrict or deny agent-made calls in the audit role or an SCP. If they deny them, the toolkit won't work in that account; the collector is unaffected. In the account's CloudTrail, calls made through the MCP server show your role session as the identity, with `aws-mcp.amazonaws.com` as the source, not your IP address.

## Where audit data lives

A real audit run produces evidence with real account data in it: account IDs, IAM principals, bucket names, and findings about where the account is weak. That evidence never belongs in this repo. Write each engagement into its own directory outside the tool checkout (for example `~/audits/<client>/<account_id>-<YYYYMMDD>/`), and when the report is final, close it out into a private engagement repository (a new repository, not a fork of this one) or an encrypted archive. `audit-runs/` is gitignored, blocked by a pre-commit hook (enable with `git config core.hooksPath .githooks`), and rejected by CI, as a backstop, not as the place for engagements. See [`skill/references/evidence-handling.md`](skill/references/evidence-handling.md).

## Developing the tool

Work in a clone separate from the one you audit with, on a branch, through pull requests. Never put real account data in commits, pull requests or test fixtures: use the documentation placeholder account IDs `111122223333` and `444455556666`, and check a diff for real identifiers before pushing. Test data for the skill's eval suite is synthetic and lives in `skill/evals/fixtures/`.

When CIS, another framework or an AWS service changes, recheck the check catalog and its framework mappings with [`docs/maintaining-check-mappings.md`](docs/maintaining-check-mappings.md).

## Releases

Audits run from a release tag, and each engagement records the tag it used. After merging changes to `main`, a maintainer tags a release:

```bash
./tag_release.sh 0.1.0    # creates and pushes v0.1.0
```

The script refuses to run with uncommitted or untracked files, or if the tag already exists, and tags the newest commit on `origin/main`.

### Choosing the version

The version tells auditors whether findings from the new release compare with earlier ones, and whether anything they deployed is affected.

| Change | Version |
|---|---|
| Earlier snapshot or findings files can't be read, or an existing field changes meaning | major |
| A finding can change: checks, the collector, the exceptions logic | minor |
| Fields added to the snapshot or findings files, even if no pass or fail result changes | minor |
| A framework citation in `CHECKS_META` changes, even if no pass or fail result changes | minor |
| The audit role gains or loses a permission (the release notes say what to redeploy) | minor |
| A template or module you could deploy is removed | minor |
| An audit role Sid is renamed with no change to its permissions | patch |
| Documentation, reference links, report layout | patch |

When a release has more than one kind of change, use the highest. The release notes start by naming the version type and the reason, and say whether findings from the previous release are directly comparable.

## Security scanning

This repo is scanned with GitGuardian, with nothing excluded. `skill/evals/fixtures/` holds synthetic test data for the skill's eval suite. One file there has the shape of an IAM credential report, so a keyword-proximity detector could flag it; it contains no credentials. See [`skill/evals/fixtures/README.md`](skill/evals/fixtures/README.md). If a scan flags that directory, confirm the match is fixture data before excluding anything. Treat a finding anywhere else as real until shown otherwise.

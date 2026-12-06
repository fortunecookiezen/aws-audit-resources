# Ad hoc audit commands for AWS CloudShell

Copy-and-paste commands for looking at an AWS account or organization during
an audit, from an [AWS CloudShell](https://docs.aws.amazon.com/cloudshell/)
session. Each command writes a report for a person to read: the same result
as **markdown** (`.md`), **plain text** (`.txt`) and **JSON** (`.json`) files,
ready to download from CloudShell or commit to a private engagement
repository.

These reports are working material, such as a view of the organization, a
list to discuss with the client, or an attachment to a working paper. They
are not engagement evidence. The audit skill's own collectors in
[`../skill/scripts/`](../skill/scripts/) write evidence files (a timestamped
JSON file with a SHA-256 for the engagement's `evidence/` directory). Use
those when a result has to support a finding or an attestation.

## How to use these commands

1. **Open CloudShell** in the account to look at, or open it anywhere and
   assume the audit role (see [Authentication](#authentication)). The
   reports are about whatever account and region the session's credentials
   and `AWS_REGION` point at; each file records both. Commands under
   [aws organizations](#aws-organizations) must run in the organization's
   management account, or in an account that is a delegated administrator
   for Organizations.
2. **Paste the [Setup](#setup-paste-once-per-session) block** once per
   CloudShell session. It installs a small helper, `~/bin/audit-report`,
   that every command below uses to write its files. If you've set up
   CloudShell with [`../cloudshell/setup.sh`](../cloudshell/README.md), the
   helper is already installed and on your `PATH` in every session, so you
   can skip this step.
3. **Paste a command block.** Blocks with settings at the top (for example
   `ACCOUNT_ID=""`) can be pasted as they are to use the defaults, or edited
   first. Every block works in bash or zsh: anything with more than one step
   runs inside `bash <<'EOF' ... EOF`.
4. **Get the files out.** Each command prints the three paths it wrote,
   under `~/audit-reports/` by default:

   ```text
   ~/audit-reports/<report>-<account-id>-<UTC timestamp>.md
   ~/audit-reports/<report>-<account-id>-<UTC timestamp>.txt
   ~/audit-reports/<report>-<account-id>-<UTC timestamp>.json
   ```

   - **Download** a file with CloudShell's **Actions > Download file**,
     using its full path. CloudShell downloads one file at a time, so to
     take everything at once, bundle the directory and download the bundle:

     ```bash
     tar -czf ~/audit-reports.tar.gz -C ~ audit-reports && echo "Download $HOME/audit-reports.tar.gz"
     ```

   - **Commit** the files to the engagement's **private** repository, for
     example by cloning it in CloudShell and copying `~/audit-reports/` into
     it. Never commit them to this repository: it's public, and these files
     hold real account IDs, names, emails and configuration. Its
     `.gitignore`, pre-commit hook and CI check reject an `audit-runs/`
     directory, but nothing stops a report saved anywhere else. See
     [`../skill/references/evidence-handling.md`](../skill/references/evidence-handling.md).

5. **Clean up.** CloudShell keeps your home directory between sessions (it
   is deleted after 120 days without use). When the files are downloaded or
   committed, remove them:

   ```bash
   rm -rf ~/audit-reports ~/audit-reports.tar.gz
   ```

To write somewhere other than `~/audit-reports/`, set
`AUDIT_REPORT_DIR=/some/dir` (for example, a directory inside a cloned
engagement repository) after pasting Setup.

### What's in each file

Every report starts with the account ID, the identity that collected it, the
region and the collection time (UTC), then the result:

- **`.md`**: tables (or a code block, for the organization tree), for
  reading on GitHub or pasting into a document.
- **`.txt`**: the same tables in fixed-width columns, for reading in a
  terminal or an email.
- **`.json`**: the same data as structured JSON
  (`{title, collected_at, account_id, caller_arn, region, sections}`), for
  diffing two runs or further processing with `jq`.

A command that finds nothing still writes its files, saying "None." A
command that can't run (missing permission, service not enabled) prints the
AWS error and writes no files.

## Setup (paste once per session)

This installs `~/bin/audit-report`, puts `~/bin` on the `PATH`, and checks
that the session has AWS credentials. Paste it again in each new CloudShell
session (it's safe to paste more than once).

```bash
mkdir -p "$HOME/bin"
cat > "$HOME/bin/audit-report" <<'AUDIT_REPORT'
#!/usr/bin/env bash
# audit-report NAME "TITLE" < data.json
#
# Writes one report as NAME-<account>-<UTC timestamp>.{md,txt,json} under
# $AUDIT_REPORT_DIR (default ~/audit-reports) and prints the paths.
# The data on stdin is either a JSON array of objects (one table), or
#   {"sections": [{"heading": "...", "note": "...", "rows": [{...}, ...]},
#                 {"heading": "...", "lines": ["...", ...]}, ...]}
# where every key is optional except that a section has rows, lines or a note.
set -euo pipefail
if [ $# -ne 2 ]; then echo "usage: audit-report NAME \"TITLE\" < data.json" >&2; exit 1; fi
name="$1"; title="$2"
dir="${AUDIT_REPORT_DIR:-$HOME/audit-reports}"
data="$(cat)"
if [ -z "$data" ]; then
  echo "audit-report: no data received (the command before it failed; see its error above); nothing written." >&2
  exit 1
fi
if ! jq -e 'type == "array" or (type == "object" and has("sections"))' >/dev/null 2>&1 <<<"$data"; then
  echo "audit-report: expected a JSON array or an object with \"sections\" on stdin; nothing written." >&2
  exit 1
fi
ident="$(aws sts get-caller-identity --output json)"
region="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
stamp="$(printf '%s' "$now" | tr -d ':-')"
account="$(jq -r '.Account' <<<"$ident")"
mkdir -p "$dir"
base="${dir%/}/$name-$account-$stamp"

jq --arg title "$title" --arg now "$now" --arg region "$region" --argjson ident "$ident" '
  {title: $title, collected_at: $now, account_id: $ident.Account, caller_arn: $ident.Arn,
   region: (if $region == "" then null else $region end),
   sections: (if type == "array" then [{rows: .}] else .sections end)}' <<<"$data" >"$base.json"

jq -r '
  def cell: if . == null then ""
    elif type == "array" then map(if type == "string" then . else tojson end) | join(", ")
    elif type == "object" then tojson
    elif type == "boolean" then (if . then "yes" else "no" end)
    else tostring end | gsub("\r?\n"; " ");
  def cols: reduce .[] as $r ([]; . + (($r | keys_unsorted) - .));
  "# \(.title)", "",
  "- Account: \(.account_id)", "- Collected by: \(.caller_arn)",
  "- Region: \(.region // "-")", "- Collected at: \(.collected_at)", "",
  (.sections[] |
    (if .heading then "## \(.heading)", "" else empty end),
    (if .note then .note, "" else empty end),
    (if has("lines") then "```text", .lines[], "```", "" else empty end),
    (if has("rows") then
      (if (.rows | length) == 0 then "None.", ""
       else (.rows | cols) as $c
         | "| " + ($c | join(" | ")) + " |",
           "|" + ($c | map("---") | join("|")) + "|",
           (.rows[] as $r | "| " + ($c | map($r[.] | cell | gsub("\\|"; "\\|")) | join(" | ")) + " |"),
           ""
       end)
     else empty end))' "$base.json" >"$base.md"

jq -r '
  def cell: if . == null then ""
    elif type == "array" then map(if type == "string" then . else tojson end) | join(", ")
    elif type == "object" then tojson
    elif type == "boolean" then (if . then "yes" else "no" end)
    else tostring end | gsub("\r?\n"; " ");
  def cols: reduce .[] as $r ([]; . + (($r | keys_unsorted) - .));
  def pad($n): if length < $n then . + (" " * ($n - length)) else . end;
  def rule($c): reduce range(0; length) as $_ (""; . + $c);
  .title, (.title | rule("=")), "",
  "Account:      \(.account_id)", "Collected by: \(.caller_arn)",
  "Region:       \(.region // "-")", "Collected at: \(.collected_at)", "",
  (.sections[] |
    (if .heading then .heading, (.heading | rule("-")), "" else empty end),
    (if .note then .note, "" else empty end),
    (if has("lines") then .lines[], "" else empty end),
    (if has("rows") then
      (if (.rows | length) == 0 then "None.", ""
       else (.rows | cols) as $c
         | (.rows | map(. as $r | $c | map($r[.] | cell))) as $cells
         | ([range(0; $c | length)] | map(. as $i | ([$c[$i] | length] + ($cells | map(.[$i] | length)) | max))) as $w
         | ([range(0; $c | length)] | map(. as $i | $c[$i] | pad($w[$i])) | join("  ") | sub(" +$"; "")),
           ([range(0; $c | length)] | map(. as $i | "" | pad($w[$i]) | gsub(" "; "-")) | join("  ")),
           ($cells[] | . as $row | [range(0; $c | length)] | map(. as $i | $row[$i] | pad($w[$i])) | join("  ") | sub(" +$"; "")),
           ""
       end)
     else empty end))' "$base.json" >"$base.txt"

printf '%s\n' "$base.md" "$base.txt" "$base.json"
AUDIT_REPORT
chmod +x "$HOME/bin/audit-report"
case ":$PATH:" in *":$HOME/bin:"*) ;; *) export PATH="$HOME/bin:$PATH" ;; esac
export AUDIT_REPORT_DIR="${AUDIT_REPORT_DIR:-$HOME/audit-reports}"
aws sts get-caller-identity --query '[Account, Arn]' --output text && echo "Reports go to $AUDIT_REPORT_DIR"
```

## Authentication

### assume remote role for auditing purposes

Before assuming the remote role _remember to export AUDIT_ROLE_ARN and
AUDIT_SESSION_NAME_. Set the session name to who is collecting and when
(`<auditor>-<YYYYMMDD>`), so the audited account's CloudTrail shows who made
each call - see `../skill/SKILL.md`, Step 2 (for example, `jdoe-20261013`).
This sets credentials in the current shell and writes no files.

```bash
export AUDIT_SESSION_NAME="<auditor>-<YYYYMMDD>"
eval $(aws sts assume-role --role-arn $AUDIT_ROLE_ARN \
--role-session-name "$AUDIT_SESSION_NAME" | jq -r '.Credentials | "export AWS_ACCESS_KEY_ID=\(.AccessKeyId)\nexport AWS_SECRET_ACCESS_KEY=\(.SecretAccessKey)\nexport AWS_SESSION_TOKEN=\(.SessionToken)\n"')
```

## aws cloudwatch

### CloudWatch alarms

Every metric and composite alarm in the current region, with its state and
what it notifies.

```bash
aws cloudwatch describe-alarms --output json | jq '
  [(.MetricAlarms[] | {alarm: .AlarmName, kind: "metric", state: .StateValue,
     metric: (if .MetricName then "\(.Namespace) \(.MetricName)" else "(metric math)" end),
     actions_enabled: .ActionsEnabled, alarm_actions: .AlarmActions}),
   (.CompositeAlarms[] | {alarm: .AlarmName, kind: "composite", state: .StateValue,
     metric: .AlarmRule, actions_enabled: .ActionsEnabled, alarm_actions: .AlarmActions})]' \
  | audit-report cloudwatch-alarms "CloudWatch alarms"
```

### Alarms for one metric

Edit the settings first: the example finds alarms on one EC2 instance's CPU.

```bash
bash <<'EOF'
METRIC="CPUUtilization"
NAMESPACE="AWS/EC2"
DIMENSIONS="Name=InstanceId,Value=i-1234567890abcdef0"
set -euo pipefail
aws cloudwatch describe-alarms-for-metric --metric-name "$METRIC" --namespace "$NAMESPACE" \
  --dimensions $DIMENSIONS --output json \
  | jq '[.MetricAlarms[] | {alarm: .AlarmName, state: .StateValue, statistic: (.Statistic // .ExtendedStatistic),
         threshold: "\(.ComparisonOperator) \(.Threshold)", period_seconds: .Period, alarm_actions: .AlarmActions}]' \
  | audit-report cloudwatch-alarms-for-metric "CloudWatch alarms for $NAMESPACE $METRIC ($DIMENSIONS)"
EOF
```

## aws EC2 Security Groups

### Instances

Every EC2 instance in the current region, one row per instance, with its
network placement, addresses, instance profile and security groups.

```bash
aws ec2 describe-instances --output json | jq '
  [.Reservations[].Instances[] | {
     instance_id: .InstanceId,
     name: ((.Tags // []) | map(select(.Key == "Name")) | first | .Value),
     state: .State.Name, type: .InstanceType, key_name: .KeyName,
     instance_profile: .IamInstanceProfile.Arn, vpc_id: .VpcId, subnet_id: .SubnetId,
     private_ips: [.NetworkInterfaces[].PrivateIpAddresses[]?.PrivateIpAddress],
     public_ips: [.NetworkInterfaces[].Association.PublicIp? // empty],
     security_groups: [.SecurityGroups[] | "\(.GroupName) (\(.GroupId))"]}]' \
  | audit-report ec2-instances "EC2 instances"
```

### Security group rules open to the internet

Every inbound rule, in every security group in the current region, that
allows traffic from anywhere (`0.0.0.0/0` or `::/0`).

```bash
aws ec2 describe-security-groups --output json | jq '
  [.SecurityGroups[] as $g | $g.IpPermissions[] as $p
   | ([$p.IpRanges[]?.CidrIp | select(. == "0.0.0.0/0")] + [$p.Ipv6Ranges[]?.CidrIpv6 | select(. == "::/0")]) as $open
   | select($open | length > 0)
   | {group_id: $g.GroupId, group_name: $g.GroupName, vpc_id: $g.VpcId,
      protocol: (if $p.IpProtocol == "-1" then "all" else $p.IpProtocol end),
      ports: (if $p.IpProtocol == "-1" or $p.FromPort == null or $p.FromPort == -1 then "all"
              elif $p.FromPort == $p.ToPort then "\($p.FromPort)" else "\($p.FromPort)-\($p.ToPort)" end),
      sources: $open}]' \
  | audit-report sg-open-to-internet "Security group rules open to the internet"
```

### Security groups open to the internet on specific ports

The same check narrowed to the ports listed in `PORTS` (by default SSH 22,
HTTP 80, HTTPS 443 and RDP 3389). A port counts as open when a rule from
anywhere covers it: a single-port rule, a port range that includes it, or an
all-traffic rule.

```bash
bash <<'EOF'
PORTS="22 80 443 3389"
set -euo pipefail
aws ec2 describe-security-groups --output json | jq --arg ports "$PORTS" '
  ($ports | split(" ") | map(select(length > 0) | tonumber)) as $want
  | [$want[] as $port | .SecurityGroups[] as $g | $g.IpPermissions[] as $p
     | ([$p.IpRanges[]?.CidrIp | select(. == "0.0.0.0/0")] + [$p.Ipv6Ranges[]?.CidrIpv6 | select(. == "::/0")]) as $open
     | select($open | length > 0)
     | select($p.IpProtocol == "-1"
              or (($p.IpProtocol == "tcp" or $p.IpProtocol == "udp" or $p.IpProtocol == "6" or $p.IpProtocol == "17")
                  and $p.FromPort <= $port and $port <= $p.ToPort))
     | {port: $port, group_id: $g.GroupId, group_name: $g.GroupName, vpc_id: $g.VpcId,
        protocol: (if $p.IpProtocol == "-1" then "all" else $p.IpProtocol end),
        rule_ports: (if $p.IpProtocol == "-1" then "all" elif $p.FromPort == $p.ToPort then "\($p.FromPort)" else "\($p.FromPort)-\($p.ToPort)" end),
        sources: $open}]' \
  | audit-report sg-open-ports "Security groups open to the internet on ports $PORTS"
EOF
```

### Network interfaces using a security group

Edit `SG_ID` first: which network interfaces (and so which instances, load
balancers, endpoints and so on) a security group is attached to.

```bash
bash <<'EOF'
SG_ID="sg-0123456789abcdef0"
set -euo pipefail
aws ec2 describe-network-interfaces --filters "Name=group-id,Values=$SG_ID" --output json \
  | jq '[.NetworkInterfaces[] | {network_interface_id: .NetworkInterfaceId, type: .InterfaceType,
         attached_to: (.Attachment.InstanceId // .RequesterId // .Description), subnet_id: .SubnetId,
         private_ip: .PrivateIpAddress, public_ip: .Association.PublicIp, description: .Description}]' \
  | audit-report sg-network-interfaces "Network interfaces using $SG_ID"
EOF
```

## aws GuardDuty; service principal`guardduty.amazonaws.com`

### GuardDuty detectors in every region

Whether GuardDuty is enabled in each region enabled for the account. A
region with no detector, or a suspended one, is not monitored.

```bash
bash <<'EOF'
set -euo pipefail
for region in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text | tr '\t' '\n' | sort); do
  detector="$(aws guardduty list-detectors --region "$region" --query 'DetectorIds[0]' --output text 2>/dev/null || echo ERROR)"
  case "$detector" in
    None|"") jq -n --arg r "$region" '{region: $r, guardduty: "not enabled", detector_id: null, status: null}' ;;
    ERROR) jq -n --arg r "$region" '{region: $r, guardduty: "could not check (no access to this region?)", detector_id: null, status: null}' ;;
    *) status="$(aws guardduty get-detector --region "$region" --detector-id "$detector" --query Status --output text)"
       jq -n --arg r "$region" --arg d "$detector" --arg s "$status" \
         '{region: $r, guardduty: (if $s == "ENABLED" then "enabled" else "suspended" end), detector_id: $d, status: $s}' ;;
  esac
done | jq -s '.' | audit-report guardduty-regions "GuardDuty in every enabled region"
EOF
```

### GuardDuty coverage

Runtime monitoring coverage in the current region: how many resources are
healthy or unhealthy, by status and by resource type.

```bash
bash <<'EOF'
set -euo pipefail
detector="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"
if [ "$detector" = "None" ]; then echo "GuardDuty isn't enabled in ${AWS_REGION:-this region}." >&2; exit 1; fi
aws guardduty get-coverage-statistics --detector-id "$detector" \
  --statistics-type COUNT_BY_COVERAGE_STATUS COUNT_BY_RESOURCE_TYPE --output json \
  | jq '{sections: [
      {heading: "By coverage status", rows: (.CoverageStatistics.CountByCoverageStatus // {} | to_entries | map({coverage_status: .key, resources: .value}))},
      {heading: "By resource type", rows: (.CoverageStatistics.CountByResourceType // {} | to_entries | map({resource_type: .key, resources: .value}))}]}' \
  | audit-report guardduty-coverage "GuardDuty runtime coverage"
EOF
```

### GuardDuty organization statistics

Only in the GuardDuty delegated administrator account: how many member
accounts have GuardDuty and each protection plan enabled.

```bash
aws guardduty get-organization-statistics --output json | jq '
  .OrganizationDetails.OrganizationStatistics as $s
  | {sections: [
      {heading: "Accounts", rows: [{total: $s.TotalAccountsCount, members: $s.MemberAccountsCount,
                                    active: $s.ActiveAccountsCount, enabled: $s.EnabledAccountsCount}]},
      {heading: "Protection plans", rows: [($s.CountByFeature // [])[] | {feature: .Name, enabled_accounts: .EnabledAccountsCount}]}]}' \
  | audit-report guardduty-organization "GuardDuty organization statistics"
```

### GuardDuty findings

The most recently updated findings in the current region (up to
`MAX_FINDINGS`, newest first), excluding archived ones.

```bash
bash <<'EOF'
MAX_FINDINGS=50
set -euo pipefail
detector="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"
if [ "$detector" = "None" ]; then echo "GuardDuty isn't enabled in ${AWS_REGION:-this region}." >&2; exit 1; fi
ids="$(aws guardduty list-findings --detector-id "$detector" \
  --finding-criteria '{"Criterion": {"service.archived": {"Eq": ["false"]}}}' \
  --sort-criteria '{"AttributeName": "updatedAt", "OrderBy": "DESC"}' \
  --max-items "$MAX_FINDINGS" --query 'FindingIds' --output json)"
findings='[]'
for batch in $(jq -c '[range(0; length; 50) as $i | .[$i:$i + 50]] | .[]' <<<"$ids"); do
  findings="$(aws guardduty get-findings --detector-id "$detector" --finding-ids "$batch" --output json \
    | jq --argjson acc "$findings" '$acc + .Findings')"
done
jq 'sort_by(.UpdatedAt) | reverse | map({updated: .UpdatedAt,
      severity: ((if .Severity >= 7 then "High" elif .Severity >= 4 then "Medium" else "Low" end) + " (\(.Severity))"),
      type: .Type, title: .Title, resource_type: .Resource.ResourceType, count: .Service.Count, finding_id: .Id})' <<<"$findings" \
  | audit-report guardduty-findings "GuardDuty findings (latest $MAX_FINDINGS, not archived)"
EOF
```

## aws IAM

### Account password policy

The IAM password policy. An account without one uses the AWS default.

```bash
bash <<'EOF'
set -euo pipefail
if policy="$(aws iam get-account-password-policy --output json 2>/tmp/pwpolicy.err)"; then
  jq '.PasswordPolicy | to_entries | map({setting: .key, value: .value})' <<<"$policy"
elif grep -q NoSuchEntity /tmp/pwpolicy.err; then
  echo '{"sections": [{"note": "No IAM password policy is set, so the AWS default applies (8 characters minimum, at least three character types, no expiry or reuse prevention)."}]}'
else
  cat /tmp/pwpolicy.err >&2; exit 1
fi | audit-report iam-password-policy "IAM account password policy"
EOF
```

### Account summary

Counts and quotas for IAM entities in the account, including whether the
root user has MFA (`AccountMFAEnabled`) and access keys
(`AccountAccessKeysPresent`).

```bash
aws iam get-account-summary --output json \
  | jq '.SummaryMap | to_entries | map({item: .key, value: .value})' \
  | audit-report iam-account-summary "IAM account summary"
```

### IAM users

Every IAM user, when they were created, and when they last signed in to the
console with a password.

```bash
aws iam list-users --output json \
  | jq '[.Users[] | {user: .UserName, arn: .Arn, created: .CreateDate, password_last_used: .PasswordLastUsed}]' \
  | audit-report iam-users "IAM users"
```

### Credential report

Generates the IAM credential report (it can take a few seconds) and writes
the columns an audit usually needs for each user: console password and MFA,
access keys and their age and last use. The full CSV from AWS is saved
alongside as `credential-report-<UTC timestamp>.csv`.

```bash
bash <<'EOF'
set -euo pipefail
until [ "$(aws iam generate-credential-report --query State --output text)" = "COMPLETE" ]; do sleep 2; done
dir="${AUDIT_REPORT_DIR:-$HOME/audit-reports}"; mkdir -p "$dir"
csv="$dir/credential-report-$(date -u +%Y%m%dT%H%M%SZ).csv"
aws iam get-credential-report --query Content --output text | base64 --decode >"$csv"
echo "$csv"
python3 -c 'import csv, json, sys; print(json.dumps(list(csv.DictReader(open(sys.argv[1])))))' "$csv" \
  | jq 'map({user, password_enabled, password_last_used, mfa_active,
             access_key_1_active, access_key_1_last_rotated, access_key_1_last_used_date,
             access_key_2_active, access_key_2_last_rotated, access_key_2_last_used_date})' \
  | audit-report iam-credential-report "IAM credential report"
EOF
```

### IAM Access Analyzer analyzers

The analyzers in the current region and what they look for: external access
(`ACCOUNT`, `ORGANIZATION`) or unused access (`*_UNUSED_ACCESS`).

```bash
aws accessanalyzer list-analyzers --output json \
  | jq '[.analyzers[] | {name, type, status, created: .createdAt, last_resource_analyzed: .lastResourceAnalyzedAt, arn}]' \
  | audit-report access-analyzers "IAM Access Analyzer analyzers"
```

### IAM Access Analyzer external access findings

Active findings from the region's `ACCOUNT` or `ORGANIZATION` analyzer:
resources shared outside the account or organization.

```bash
bash <<'EOF'
set -euo pipefail
arn="$(aws accessanalyzer list-analyzers --query "analyzers[?type=='ORGANIZATION' || type=='ACCOUNT'] | [0].arn" --output text)"
if [ "$arn" = "None" ]; then echo "No external access analyzer in ${AWS_REGION:-this region}." >&2; exit 1; fi
aws accessanalyzer list-findings --analyzer-arn "$arn" --filter '{"status": {"eq": ["ACTIVE"]}}' --output json \
  | jq '[.findings[] | {resource, resource_type: .resourceType, resource_owner: .resourceOwnerAccount,
         public: .isPublic, principal: .principal, actions: .action, condition: .condition, updated: .updatedAt}]' \
  | audit-report access-analyzer-external "IAM Access Analyzer external access findings (active)"
EOF
```

### IAM Access Analyzer unused access findings

Active findings from the region's unused access analyzer, if one exists:
unused roles, access keys, passwords and permissions.

```bash
bash <<'EOF'
set -euo pipefail
arn="$(aws accessanalyzer list-analyzers --query "analyzers[?type=='ORGANIZATION_UNUSED_ACCESS' || type=='ACCOUNT_UNUSED_ACCESS'] | [0].arn" --output text)"
if [ "$arn" = "None" ]; then echo "No unused access analyzer in ${AWS_REGION:-this region}." >&2; exit 1; fi
aws accessanalyzer list-findings-v2 --analyzer-arn "$arn" --filter '{"status": {"eq": ["ACTIVE"]}}' --output json \
  | jq '[.findings[] | {resource, resource_type: .resourceType, finding_type: .findingType,
         resource_owner: .resourceOwnerAccount, updated: .updatedAt}]' \
  | audit-report access-analyzer-unused "IAM Access Analyzer unused access findings (active)"
EOF
```

### install [iam-collect](https://github.com/cloud-copilot/iam-collect) and [iam-lens](https://github.com/cloud-copilot/iam-lens) and download iam policies from account

These are third-party tools with their own output format; they don't use
`audit-report`.

```bash
npm install -g @cloud-copilot/iam-collect @cloud-copilot/iam-lens --prefix .
iam-collect init
iam-collect download --region YOUR_REGION_HERE
```

## aws organizations

Run these in the organization's management account, or in a delegated
administrator account for Organizations.

### Accounts in the organization

Every account, with its status and how and when it joined.

```bash
aws organizations list-accounts --output json \
  | jq '[.Accounts | sort_by(.Name)[] | {account_id: .Id, name: .Name, email: .Email,
         status: (.State // .Status), joined: .JoinedMethod, joined_at: .JoinedTimestamp}]' \
  | audit-report org-accounts "Accounts in the organization"
```

### Policies that apply to each account

The organization's structure (root, OUs and accounts), then, for each
account, every organization policy that applies to it: those attached to the
account itself and those inherited from its OUs and the root, with where
each is attached. A final table lists each policy and everything it's
attached to.

- `ACCOUNT_ID`: one account's policies only; blank for every account. The
  organization tree is always shown in full.
- `POLICY_TYPES`: comma-separated policy types, such as
  `SERVICE_CONTROL_POLICY,RESOURCE_CONTROL_POLICY,TAG_POLICY`; blank for
  every type enabled on the root. A type that isn't enabled is skipped
  with a warning.

SCPs and RCPs never restrict the management account; the report says so
beside it. For a file to use as evidence (policy documents, effective
policies, a SHA-256), use
[`../skill/scripts/list_account_policies.sh`](../skill/scripts/list_account_policies.sh)
instead.

```bash
bash <<'EOF'
ACCOUNT_ID=""
POLICY_TYPES=""
set -euo pipefail
roots="$(aws organizations list-roots --output json)"
org="$(aws organizations describe-organization --output json)"
root_id="$(jq -r '.Roots[0].Id' <<<"$roots")"
mgmt="$(jq -r '.Organization.MasterAccountId' <<<"$org")"
enabled="$(jq -c '[.Roots[0].PolicyTypes[]? | select(.Status == "ENABLED") | .Type] | sort' <<<"$roots")"
if [ -n "$POLICY_TYPES" ]; then
  types="$(jq -cn --arg t "$POLICY_TYPES" '$t | split(",") | map(gsub("\\s"; "") | ascii_upcase | select(length > 0)) | unique')"
  skipped="$(jq -r --argjson e "$enabled" '. - $e | join(", ")' <<<"$types")"
  [ -z "$skipped" ] || echo "Skipping $skipped: not enabled on the organization root. Enabled: $(jq -r 'join(", ")' <<<"$enabled")" >&2
  types="$(jq -c --argjson e "$enabled" 'map(select(. as $t | $e | index($t)))' <<<"$types")"
else
  types="$enabled"
fi
[ "$(jq length <<<"$types")" -gt 0 ] || { echo "No enabled policy types to report." >&2; exit 1; }
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT

# The organization tree: every OU and account, with its parent.
jq -c '{id: .Roots[0].Id, kind: "ROOT", name: .Roots[0].Name, parent: null}' <<<"$roots" >"$work/nodes"
add_children() {
  local parent="$1" ous accounts id
  accounts="$(aws organizations list-accounts-for-parent --parent-id "$parent" --output json)"
  jq -c --arg p "$parent" '.Accounts[] | {id: .Id, kind: "ACCOUNT", name: .Name, parent: $p, status: (.State // .Status)}' <<<"$accounts" >>"$work/nodes"
  ous="$(aws organizations list-organizational-units-for-parent --parent-id "$parent" --output json)"
  jq -c --arg p "$parent" '.OrganizationalUnits[] | {id: .Id, kind: "OU", name: .Name, parent: $p}' <<<"$ous" >>"$work/nodes"
  for id in $(jq -r '.OrganizationalUnits[].Id' <<<"$ous"); do add_children "$id"; done
}
add_children "$root_id"
if [ -n "$ACCOUNT_ID" ] && ! jq -e --arg a "$ACCOUNT_ID" 'select(.id == $a)' "$work/nodes" >/dev/null; then
  echo "Account $ACCOUNT_ID is not in this organization." >&2; exit 1
fi

# Every attachment of every policy of the chosen types.
: >"$work/attachments"
for type in $(jq -r '.[]' <<<"$types"); do
  policies="$(aws organizations list-policies --filter "$type" --output json)"
  for pid in $(jq -r '.Policies[].Id' <<<"$policies"); do
    aws organizations list-targets-for-policy --policy-id "$pid" --output json \
      | jq -c --arg t "$type" --arg pid "$pid" --argjson p "$policies" \
          '.Targets[] | {type: $t, policy_id: $pid, policy: ($p.Policies[] | select(.Id == $pid) | .Name), target: .TargetId}' \
      >>"$work/attachments"
  done
done

jq -n --slurpfile nodes "$work/nodes" --slurpfile att "$work/attachments" \
  --argjson types "$types" --arg only "$ACCOUNT_ID" --arg mgmt "$mgmt" '
  ($nodes | map({key: .id, value: .}) | from_entries) as $by_id
  | def node_label: if .kind == "ROOT" then "Root (\(.id))" elif .kind == "OU" then "OU \(.name) (\(.id))" else "\(.name) (\(.id))" end;
    def chain($id): if $id == null then [] else [$by_id[$id]] + chain($by_id[$id].parent) end;
    def tree($id; $depth):
      ($by_id[$id]) as $n
      | ("  " * $depth) + ($n | node_label)
        + (if $n.kind == "ACCOUNT" and $n.id == $mgmt then "  [management account]" else "" end)
        + (if $n.kind == "ACCOUNT" and ($n.status // "ACTIVE") != "ACTIVE" then "  [\($n.status)]" else "" end),
        ($nodes | map(select(.parent == $id)) | sort_by(.kind != "OU", .name) | .[] | tree(.id; $depth + 1));
  {sections: (
    [{heading: "Organization structure", lines: [tree($nodes[0].id; 0)]}]
    + ([$nodes[] | select(.kind == "ACCOUNT" and ($only == "" or .id == $only))] | sort_by(.name)
      | map(. as $a | chain($a.id) as $c | ($c | map(.id)) as $ids
        | {heading: "\($a.name) (\($a.id))",
           note: ("Path: " + ($c | reverse | map(node_label) | join(" > "))
                  + (if $a.id == $mgmt then ". This is the management account: SCPs and RCPs do not restrict it." else "" end)),
           rows: [$types[] as $t
                  | ($att | map(select(.type == $t and (.target as $x | $ids | index($x) != null))) | group_by(.policy_id)) as $groups
                  | if ($groups | length) == 0 then {policy_type: $t, policy: "(none)", policy_id: null, attached_at: null, inherited: null}
                    else ($groups[] | {policy_type: $t, policy: .[0].policy, policy_id: .[0].policy_id,
                          attached_at: (map(.target) | unique | sort_by(. as $x | $ids | index($x)) | map($by_id[.] | node_label)),
                          inherited: (map(.target) | index($a.id) == null)})
                    end]}))
    + [{heading: "Policies and where they are attached",
        rows: ($att | group_by(.policy_id) | map({policy_type: .[0].type, policy: .[0].policy, policy_id: .[0].policy_id,
                attached_to: (map(.target | $by_id[.] // {id: ., kind: "?", name: .})
                  | sort_by((if .kind == "ROOT" then 0 elif .kind == "OU" then 1 else 2 end), .name) | map(node_label))}) | sort_by(.policy_type, .policy))}])}' \
  | audit-report org-policies "Organization policies by account"
EOF
```

### Security, operations and billing contacts

The account's alternate contacts. AWS sends security notifications to the
security contact, so a missing one is worth raising. Leave `ACCOUNT_ID` blank
for the current account; from the management account, set it to a member
account's ID (this needs trusted access for AWS Account Management).

```bash
bash <<'EOF'
ACCOUNT_ID=""
set -euo pipefail
for type in SECURITY OPERATIONS BILLING; do
  if out="$(aws account get-alternate-contact --alternate-contact-type "$type" ${ACCOUNT_ID:+--account-id "$ACCOUNT_ID"} --output json 2>/tmp/contact.err)"; then
    jq '.AlternateContact | {contact_type: .AlternateContactType, name: .Name, title: .Title, email: .EmailAddress, phone: .PhoneNumber}' <<<"$out"
  elif grep -q ResourceNotFoundException /tmp/contact.err; then
    jq -n --arg t "$type" '{contact_type: $t, name: "NOT SET", title: null, email: null, phone: null}'
  else
    cat /tmp/contact.err >&2; exit 1
  fi
done | jq -s '.' | audit-report account-contacts "Alternate contacts${ACCOUNT_ID:+ for $ACCOUNT_ID}"
EOF
```

## aws Secretsmanager

Every secret's name and rotation status, and when it was last rotated,
changed and accessed. Secret values are never read.

```bash
aws secretsmanager list-secrets --output json \
  | jq '[.SecretList[] | {name: .Name, rotation_enabled: (.RotationEnabled // false), last_rotated: .LastRotatedDate,
         last_changed: .LastChangedDate, last_accessed: .LastAccessedDate, arn: .ARN}]' \
  | audit-report secrets "Secrets Manager secrets"
```

## aws Shield

Whether the account has a Shield Advanced subscription.

```bash
bash <<'EOF'
set -euo pipefail
if out="$(aws shield describe-subscription --output json 2>/tmp/shield.err)"; then
  jq '.Subscription | [{start: .StartTime, end: .EndTime, auto_renew: .AutoRenew,
       proactive_engagement: .ProactiveEngagementStatus, arn: .SubscriptionArn}]' <<<"$out"
elif grep -q ResourceNotFoundException /tmp/shield.err; then
  echo '{"sections": [{"note": "No Shield Advanced subscription. Shield Standard protects every account automatically."}]}'
else
  cat /tmp/shield.err >&2; exit 1
fi | audit-report shield-subscription "AWS Shield Advanced subscription"
EOF
```

## aws Support

### verify support plan is in place

Which AWS Support plan the account has, judged the same way as the audit
skill's collector. The Support API answers only on Business, Enterprise
On-Ramp and Enterprise, and only those last two offer the "critical"
severity. On Basic and Developer the API refuses, which is the answer, not an
error.

```bash
bash <<'EOF'
set -euo pipefail
if out="$(aws support describe-severity-levels --language en --region us-east-1 --output json 2>/tmp/support.err)"; then
  jq '[.severityLevels | map(.code) as $levels
       | {plan: (if ($levels | index("critical")) then "Enterprise On-Ramp or Enterprise" else "Business" end),
          support_api: "available", severity_levels: $levels}]' <<<"$out"
elif grep -q SubscriptionRequiredException /tmp/support.err; then
  echo '[{"plan": "Basic or Developer", "support_api": "not available (SubscriptionRequiredException)", "severity_levels": []}]'
else
  cat /tmp/support.err >&2; exit 1
fi | audit-report support-plan "AWS Support plan"
EOF
```

#!/usr/bin/env bash
#
# collect_region_deny_scp_evidence.sh - record which organization SCPs apply
# to an AWS account, and whether any of them deny regions outside the
# account's operating regions (an aws:RequestedRegion deny).
#
# A member account's audit role can't read SCPs, so run this in AWS CloudShell
# (or any shell with the AWS CLI and jq), signed in to the Organizations
# management account or a delegated administrator for Organizations policies.
#
# Usage:
#     bash collect_region_deny_scp_evidence.sh -a ACCOUNT_ID -r REGIONS [-o OUTPUT_DIR]
#
#   -a ACCOUNT_ID  audited member account (required)
#   -r REGIONS     operating regions, comma-separated, e.g. us-east-1,us-west-2
#                  (required); must match Operating Regions in
#                  engagement-info.md
#   -o OUTPUT_DIR  where to write the evidence file (default: .)
#
# The script walks from the account up through its OUs to the organization
# root, because an SCP attached at any of those levels applies to the
# account. It writes one file, region-deny-scp-<UTC timestamp>.json, holding:
#   - collected_at:      when the commands ran (UTC, ISO 8601)
#   - caller_identity:   aws sts get-caller-identity
#   - organization:      aws organizations describe-organization
#   - roots:             aws organizations list-roots (shows whether SCPs
#                        are enabled)
#   - target_account:    the audited account and its parent chain
#   - policies:          for each SCP that applies, the describe-policy output,
#                        list-targets-for-policy output, and where in the
#                        chain it is attached
#   - analysis:          every Deny statement conditioned on
#                        aws:RequestedRegion, and a suggested region_deny_scp
#                        value for exceptions.json
# and prints its SHA-256. In CloudShell, download the file (Actions >
# Download file) and save it in the engagement directory's evidence/
# directory. The analysis is a starting point for the auditor, not a
# verdict: read the policies themselves before attesting (see the skill's
# references/exceptions-and-exclusions.md, "region_deny_scp").

set -euo pipefail

account_id=""
operating_regions=""
out_dir="."

usage() { sed -n '2,39p' "$0" | sed 's/^# \{0,1\}//'; }

while getopts ":a:r:o:h" opt; do
  case "$opt" in
    a) account_id="$OPTARG" ;;
    r) operating_regions="$OPTARG" ;;
    o) out_dir="$OPTARG" ;;
    h) usage; exit 0 ;;
    :) echo "ERROR: option -$OPTARG requires a value." >&2; exit 1 ;;
    *) echo "ERROR: unknown option -$OPTARG (use -h for help)." >&2; exit 1 ;;
  esac
done

if [ -z "$account_id" ] || [ -z "$operating_regions" ]; then
  echo "ERROR: -a ACCOUNT_ID and -r REGIONS are required (use -h for help)." >&2
  exit 1
fi

if ! [[ "$account_id" =~ ^[0-9]{12}$ ]]; then
  echo "ERROR: account ID must be 12 digits: $account_id" >&2
  exit 1
fi

for cmd in aws jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: $cmd is required but not installed." >&2
    exit 1
  fi
done

err_file="$(mktemp)"
trap 'rm -f "$err_file"' EXIT

# Run an AWS CLI command; on failure print its error and exit.
awsj() {
  local out
  if ! out="$(aws "$@" --output json 2>"$err_file")"; then
    echo "ERROR: aws $* failed:" >&2
    cat "$err_file" >&2
    echo "Run this from the Organizations management account or a delegated administrator for Organizations policies." >&2
    exit 1
  fi
  printf '%s' "$out"
}

collected_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
file_stamp="$(date -u -d "$collected_at" +%Y%m%dT%H%M%SZ 2>/dev/null || date -u -j -f %Y-%m-%dT%H:%M:%SZ "$collected_at" +%Y%m%dT%H%M%SZ)"

caller_identity="$(awsj sts get-caller-identity)"
organization="$(awsj organizations describe-organization)"
roots="$(awsj organizations list-roots)"
caller_account="$(jq -r '.Account' <<<"$caller_identity")"
management_account="$(jq -r '.Organization.MasterAccountId' <<<"$organization")"
org_id="$(jq -r '.Organization.Id' <<<"$organization")"

if ! account="$(aws organizations describe-account --account-id "$account_id" --output json 2>"$err_file")"; then
  if grep -q AccountNotFoundException "$err_file"; then
    echo "ERROR: account $account_id is not a member of organization $org_id (management account $management_account)," >&2
    echo "which is the organization this shell is signed in to (as account $caller_account)." >&2
    echo "Sign in to the management account of the organization that holds $account_id. To find it, run this with" >&2
    echo "credentials in $account_id itself:" >&2
    echo "    aws organizations describe-organization --query 'Organization.[Id,MasterAccountId]' --output text" >&2
    echo "If that reports the account isn't in an organization, no SCP applies to it." >&2
  else
    echo "ERROR: aws organizations describe-account --account-id $account_id failed:" >&2
    cat "$err_file" >&2
  fi
  exit 1
fi
if [ "$caller_account" != "$management_account" ]; then
  echo "NOTE: running in $caller_account, not the management account $management_account (delegated administrator)." >&2
fi

if ! jq -e '[.Roots[].PolicyTypes[]? | select(.Type == "SERVICE_CONTROL_POLICY" and .Status == "ENABLED")] | length > 0' <<<"$roots" >/dev/null; then
  echo "WARNING: SCPs are not enabled on the organization root, so no SCP can deny regions." >&2
fi

if [ "$account_id" = "$management_account" ]; then
  echo "WARNING: $account_id is the management account of $org_id. SCPs don't apply to the management account;" >&2
  echo "the policies below are recorded for completeness but do not restrict it." >&2
fi

# Walk from the account up to the root: account -> OU ... -> root.
chain="$(jq -n --arg id "$account_id" '[{Id: $id, Type: "ACCOUNT"}]')"
child="$account_id"
for _ in $(seq 1 10); do
  parent="$(awsj organizations list-parents --child-id "$child" | jq -c '.Parents[0]')"
  chain="$(jq -c --argjson p "$parent" '. + [$p]' <<<"$chain")"
  [ "$(jq -r '.Type' <<<"$parent")" = "ROOT" ] && break
  child="$(jq -r '.Id' <<<"$parent")"
done

# Collect each SCP attached anywhere in the chain, once, with where it's attached.
policies="[]"
for target in $(jq -r '.[].Id' <<<"$chain"); do
  for pid in $(awsj organizations list-policies-for-target --target-id "$target" --filter SERVICE_CONTROL_POLICY | jq -r '.Policies[].Id'); do
    if jq -e --arg pid "$pid" 'any(.[]; .id == $pid)' <<<"$policies" >/dev/null; then
      policies="$(jq -c --arg pid "$pid" --arg t "$target" 'map(if .id == $pid then .attached_in_chain_at += [$t] else . end)' <<<"$policies")"
      continue
    fi
    described="$(awsj organizations describe-policy --policy-id "$pid")"
    targets="$(awsj organizations list-targets-for-policy --policy-id "$pid")"
    policies="$(jq -c --arg pid "$pid" --arg t "$target" --argjson d "$described" --argjson tg "$targets" \
      '. + [{id: $pid, attached_in_chain_at: [$t], describe_policy: $d, list_targets_for_policy: $tg}]' <<<"$policies")"
  done
done

# Analyze: find Deny statements with a condition on aws:RequestedRegion.
analysis="$(jq -n \
  --argjson policies "$policies" \
  --arg operating "$operating_regions" \
  --argjson is_mgmt "$([ "$account_id" = "$management_account" ] && echo true || echo false)" '
  ($operating | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))) as $op
  | def arr: if . == null then [] elif type == "array" then . else [.] end;
    def region_conditions:
      (.Condition // {}) | to_entries
      | map(.key as $operator | .value | to_entries[]
            | select(.key | ascii_downcase == "aws:requestedregion")
            | {operator: $operator, values: (.value | arr)});
    def other_conditions:
      (.Condition // {}) | to_entries
      | map(.key as $operator | .value | to_entries[]
            | select(.key | ascii_downcase != "aws:requestedregion")
            | {operator: $operator, key: .key, values: (.value | arr)});
  [ $policies[] as $p
    | ($p.describe_policy.Policy.Content | fromjson | .Statement | arr)[]
    | select(.Effect == "Deny")
    | region_conditions as $rc
    | select($rc | length > 0)
    | ($rc | map(select(.operator | test("^(ForAnyValue:|ForAllValues:)?StringNot(Equals|Like)(IgnoreCase)?(IfExists)?$"))) | map(.values) | add // []) as $allowed
    | ($rc | map(select(.operator | test("^(ForAnyValue:|ForAllValues:)?String(Equals|Like)(IgnoreCase)?(IfExists)?$"))) | map(.values) | add // []) as $denied
    | (has("NotAction") or ((.Action | arr) | index("*") != null)) as $broad
    | {
        policy_id: $p.id,
        policy_name: $p.describe_policy.Policy.PolicySummary.Name,
        sid: (.Sid // null),
        action: (.Action // null),
        not_action: (.NotAction // null),
        region_conditions: $rc,
        other_conditions: other_conditions,
        allowed_regions: $allowed,
        explicitly_denied_regions: $denied,
        denies_all_actions: $broad,
        allows_only_operating_regions: (($allowed | length) > 0 and ($allowed - $op | length) == 0),
        allowed_outside_operating: ($allowed - $op),
        operating_not_allowed: (if ($allowed | length) > 0 then ($op - $allowed) else [] end)
      }
  ] as $stmts
  | ($stmts | map(select(.denies_all_actions and .allows_only_operating_regions and (.other_conditions | length == 0)))) as $qualifying
  | {
      operating_regions: $op,
      is_management_account: $is_mgmt,
      region_deny_statements: $stmts,
      suggested_region_deny_scp: (
        if $is_mgmt then null
        elif ($qualifying | length) > 0 then
          {attested: true, policy_id: $qualifying[0].policy_id, denied_regions: "all_non_operating"}
        else null end),
      summary: (
        if $is_mgmt then
          "This account is the organization management account. SCPs never apply to the management account, so no SCP denies it any region; a region_deny_scp attestation cannot be supported."
        elif ($qualifying | length) > 0 then
          "SCP \($qualifying[0].policy_id) (\($qualifying[0].policy_name)) denies all actions outside \($qualifying[0].allowed_regions | join(", ")); this account inherits it."
        elif ($stmts | length) > 0 then
          "aws:RequestedRegion deny statements exist but none cleanly denies every non-operating region (narrow actions, principal exemptions, extra allowed regions, or a region list); review region_deny_statements before attesting."
        else
          "No SCP applying to this account denies by aws:RequestedRegion."
        end)
    }')"

mkdir -p "$out_dir"
out_file="${out_dir%/}/region-deny-scp-${file_stamp}.json"
jq -n \
  --arg collected_at "$collected_at" \
  --argjson caller_identity "$caller_identity" \
  --argjson organization "$organization" \
  --argjson roots "$roots" \
  --argjson account "$account" \
  --argjson chain "$chain" \
  --argjson policies "$policies" \
  --argjson analysis "$analysis" \
  '{collected_at: $collected_at,
    caller_identity: $caller_identity,
    organization: $organization,
    roots: $roots,
    target_account: {describe_account: $account, parent_chain: $chain},
    policies: $policies,
    analysis: $analysis}' \
  > "$out_file"

echo "Wrote $out_file"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$out_file"
else
  shasum -a 256 "$out_file"
fi

echo
echo "Account $account_id ($(jq -r '.Account.Name' <<<"$account")): parent chain $(jq -r 'map(.Id) | join(" -> ")' <<<"$chain")"
echo "SCPs attached to the account, its OUs or the root: $(jq -r 'map("\(.id) (\(.describe_policy.Policy.PolicySummary.Name))") | join(", ")' <<<"$policies")"
echo "Operating regions: $(jq -r '.operating_regions | join(", ")' <<<"$analysis")"
jq -r '.region_deny_statements[] |
  "  \(.policy_id) \(.sid // "(no Sid)"): allows \(.allowed_regions | join(", ") | if . == "" then "-" else . end); "
  + "denies all actions: \(.denies_all_actions); "
  + (if (.allowed_outside_operating | length) > 0 then "also allows non-operating: \(.allowed_outside_operating | join(", ")); " else "" end)
  + (if (.operating_not_allowed | length) > 0 then "blocks operating: \(.operating_not_allowed | join(", ")); " else "" end)
  + (if (.other_conditions | length) > 0 then "other conditions: \(.other_conditions | map(.key) | join(", "))" else "" end)' <<<"$analysis"
echo
summary="$(jq -r '.summary' <<<"$analysis")"
if jq -e '.suggested_region_deny_scp' <<<"$analysis" >/dev/null; then
  echo "$summary"
else
  echo "WARNING: $summary" >&2
fi

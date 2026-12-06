#!/usr/bin/env bash
#
# list_account_policies.sh - record which AWS Organizations policies apply to
# each account in an organization, including policies inherited from the
# account's OUs and the organization root, and write them to an evidence file.
#
# Policies can only be read from the organization, so run this in AWS
# CloudShell (or any shell with the AWS CLI and jq), signed in to the
# Organizations management account or a delegated administrator for
# Organizations policies.
#
# Usage:
#     bash list_account_policies.sh [-a ACCOUNT_ID] [-t TYPES] [-o OUTPUT_DIR]
#
#   -a ACCOUNT_ID  only this account (default: every account in the
#                  organization)
#   -t TYPES       policy types, comma-separated, e.g.
#                  SERVICE_CONTROL_POLICY,RESOURCE_CONTROL_POLICY,TAG_POLICY
#                  (default: every policy type enabled on the organization
#                  root; a type that isn't enabled is skipped with a
#                  warning)
#   -o OUTPUT_DIR  where to write the evidence file (default: .)
#
# For each account the script walks from the account up through its OUs to
# the organization root, because a policy attached at any of those levels
# applies to the account. It writes one file,
# account-policies-<UTC timestamp>.json, holding:
#   - collected_at:     when the commands ran (UTC, ISO 8601)
#   - caller_identity:  aws sts get-caller-identity
#   - organization:     aws organizations describe-organization
#   - roots:            aws organizations list-roots (shows which policy
#                       types are enabled)
#   - policy_types:     the policy types collected
#   - accounts:         for each account, its list-accounts entry, its
#                       parent chain, and for each policy type the policies
#                       that apply and where in the chain each is attached;
#                       for policy types other than SCPs and RCPs, also the
#                       describe-effective-policy output (the merged policy
#                       the account is actually subject to)
#   - policies:         for each policy that applies anywhere, the
#                       describe-policy output (including its content) and
#                       list-targets-for-policy output
# and prints its SHA-256. In CloudShell, download the file (Actions >
# Download file) and save it in the engagement directory's evidence/
# directory.
#
# SCPs and RCPs never restrict the management account; the script records
# them for it anyway and marks the account as the management account.

set -euo pipefail

account_filter=""
types_arg=""
out_dir="."

usage() { sed -n '2,48p' "$0" | sed 's/^# \{0,1\}//'; }

while getopts ":a:t:o:h" opt; do
  case "$opt" in
    a) account_filter="$OPTARG" ;;
    t) types_arg="$OPTARG" ;;
    o) out_dir="$OPTARG" ;;
    h) usage; exit 0 ;;
    :) echo "ERROR: option -$OPTARG requires a value." >&2; exit 1 ;;
    *) echo "ERROR: unknown option -$OPTARG (use -h for help)." >&2; exit 1 ;;
  esac
done
shift $((OPTIND - 1))
if [ $# -gt 0 ]; then
  echo "ERROR: unexpected argument: $1 (use -h for help)." >&2
  exit 1
fi

if [ -n "$account_filter" ] && ! [[ "$account_filter" =~ ^[0-9]{12}$ ]]; then
  echo "ERROR: account ID must be 12 digits: $account_filter" >&2
  exit 1
fi

for cmd in aws jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: $cmd is required but not installed." >&2
    exit 1
  fi
done

work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT
err_file="$work_dir/err"
mkdir -p "$work_dir/cache"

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

# Like awsj, but cache the result by key so repeated lookups (a parent OU
# shared by many accounts) call AWS once.
# Call it in the current shell (not in $(...)) so the cache write sticks;
# it leaves the result in $cached.
cached=""
awsj_cached() {
  local key="$1"; shift
  local file="$work_dir/cache/$key"
  if [ ! -f "$file" ]; then
    awsj "$@" >"$file"
  fi
  cached="$(cat "$file")"
}

collected_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
file_stamp="$(date -u -d "$collected_at" +%Y%m%dT%H%M%SZ 2>/dev/null || date -u -j -f %Y-%m-%dT%H:%M:%SZ "$collected_at" +%Y%m%dT%H%M%SZ)"

caller_identity="$(awsj sts get-caller-identity)"
organization="$(awsj organizations describe-organization)"
roots="$(awsj organizations list-roots)"
caller_account="$(jq -r '.Account' <<<"$caller_identity")"
management_account="$(jq -r '.Organization.MasterAccountId' <<<"$organization")"
org_id="$(jq -r '.Organization.Id' <<<"$organization")"

if [ "$caller_account" != "$management_account" ]; then
  echo "NOTE: running in $caller_account, not the management account $management_account (delegated administrator)." >&2
fi

enabled_types="$(jq -c '[.Roots[].PolicyTypes[]? | select(.Status == "ENABLED") | .Type] | unique' <<<"$roots")"
if [ -n "$types_arg" ]; then
  policy_types="$(jq -cn --arg t "$types_arg" '$t | split(",") | map(gsub("^\\s+|\\s+$"; "") | ascii_upcase) | map(select(length > 0)) | unique')"
  not_enabled="$(jq -r --argjson e "$enabled_types" '. - $e | join(", ")' <<<"$policy_types")"
  if [ -n "$not_enabled" ]; then
    echo "WARNING: skipping $not_enabled: not a policy type enabled on the organization root, so no such policy applies." >&2
    echo "Enabled types: $(jq -r 'join(", ")' <<<"$enabled_types")" >&2
  fi
  policy_types="$(jq -c --argjson e "$enabled_types" 'map(select(. as $t | $e | index($t)))' <<<"$policy_types")"
else
  policy_types="$enabled_types"
fi
if [ "$(jq 'length' <<<"$policy_types")" -eq 0 ]; then
  echo "ERROR: no policy types to collect: none of the requested types is enabled on the organization root of $org_id." >&2
  exit 1
fi

if [ -n "$account_filter" ]; then
  if ! one="$(aws organizations describe-account --account-id "$account_filter" --output json 2>"$err_file")"; then
    if grep -q AccountNotFoundException "$err_file"; then
      echo "ERROR: account $account_filter is not a member of organization $org_id (management account $management_account)," >&2
      echo "which is the organization this shell is signed in to (as account $caller_account)." >&2
    else
      echo "ERROR: aws organizations describe-account --account-id $account_filter failed:" >&2
      cat "$err_file" >&2
    fi
    exit 1
  fi
  accounts="$(jq -c '[.Account]' <<<"$one")"
else
  accounts="$(awsj organizations list-accounts | jq -c '.Accounts | sort_by(.Name)')"
fi

account_count="$(jq 'length' <<<"$accounts")"
echo "Collecting $(jq -r 'join(", ")' <<<"$policy_types") for $account_count account(s) in $org_id..." >&2

# Index every attachment once: for each policy type, list its policies and
# each policy's targets. That takes a few calls per policy, instead of one
# call per policy type for every account, OU and root.
attachments="$work_dir/attachments.jsonl"
: >"$attachments"
mkdir -p "$work_dir/targets"
for ptype in $(jq -r '.[]' <<<"$policy_types"); do
  listed="$(awsj organizations list-policies --filter "$ptype")"
  while IFS=$'\t' read -r pid pname; do
    [ -n "$pid" ] || continue
    targets="$(awsj organizations list-targets-for-policy --policy-id "$pid")"
    printf '%s' "$targets" >"$work_dir/targets/$pid.json"
    jq -c --arg t "$ptype" --arg pid "$pid" --arg name "$pname" \
      '.Targets[] | {type: $t, policy_id: $pid, policy_name: $name, target: .TargetId}' \
      <<<"$targets" >>"$attachments"
  done <<<"$(jq -r '.Policies[] | [.Id, .Name] | @tsv' <<<"$listed")"
done
all_attachments="$(jq -cs '.' "$attachments")"

accounts_out="$work_dir/accounts.jsonl"
: >"$accounts_out"
policy_ids="$work_dir/policy_ids"
: >"$policy_ids"

i=0
for account_id in $(jq -r '.[].Id' <<<"$accounts"); do
  i=$((i + 1))
  entry="$(jq -c --arg id "$account_id" '.[] | select(.Id == $id)' <<<"$accounts")"
  echo "  [$i/$account_count] $account_id $(jq -r '.Name' <<<"$entry")" >&2

  # Walk from the account up to the root: account -> OU ... -> root.
  chain="$(jq -cn --arg id "$account_id" '[{Id: $id, Type: "ACCOUNT"}]')"
  child="$account_id"
  for _ in $(seq 1 10); do
    awsj_cached "parents-$child" organizations list-parents --child-id "$child"
    parent="$(jq -c '.Parents[0]' <<<"$cached")"
    chain="$(jq -c --argjson p "$parent" '. + [$p]' <<<"$chain")"
    [ "$(jq -r '.Type' <<<"$parent")" = "ROOT" ] && break
    child="$(jq -r '.Id' <<<"$parent")"
  done

  # For each policy type, the policies attached anywhere in the chain, in
  # chain order (account first), with every level each is attached at.
  by_type="$(jq -c --argjson chain "$chain" --argjson types "$policy_types" --arg id "$account_id" '
    ($chain | map(.Id)) as $ids
    | def pos: . as $x | $ids | index($x);
      . as $att
    | reduce $types[] as $t ({};
        .[$t] = {policies: (
          [$att[] | select(.type == $t and (.target | pos) != null)]
          | group_by(.policy_id)
          | map({policy_id: .[0].policy_id, policy_name: .[0].policy_name,
                 attached_at: (map(.target) | unique | sort_by(pos))})
          | sort_by(.attached_at[0] | pos)
          | map(. + {inherited: (.attached_at | index($id) == null)}))})' <<<"$all_attachments")"
  jq -r '.[].policies[].policy_id' <<<"$by_type" >>"$policy_ids"

  # Tag, backup, AI opt-out and similar policies merge down the tree; the
  # effective policy is what actually applies. SCPs and RCPs have none.
  for ptype in $(jq -r 'to_entries[] | select(.key != "SERVICE_CONTROL_POLICY" and .key != "RESOURCE_CONTROL_POLICY") | .key' <<<"$by_type"); do
    if [ "$(jq --arg t "$ptype" '.[$t].policies | length' <<<"$by_type")" -eq 0 ]; then
      effective='{"none": "no policy of this type is attached to the account, its OUs or the root"}'
    elif eff="$(aws organizations describe-effective-policy --policy-type "$ptype" --target-id "$account_id" --output json 2>"$err_file")"; then
      effective="$eff"
    elif grep -q EffectivePolicyNotFoundException "$err_file"; then
      effective='{"none": "no policy of this type applies"}'
    else
      effective="$(jq -cn --arg e "$(cat "$err_file")" '{error: $e}')"
    fi
    by_type="$(jq -c --arg t "$ptype" --argjson e "$effective" '.[$t].describe_effective_policy = $e' <<<"$by_type")"
  done

  jq -c --argjson entry "$entry" --argjson chain "$chain" --argjson by_type "$by_type" \
    --argjson is_mgmt "$([ "$account_id" = "$management_account" ] && echo true || echo false)" -n \
    '{list_accounts_entry: $entry, is_management_account: $is_mgmt, parent_chain: $chain, policies_by_type: $by_type}' \
    >>"$accounts_out"
done

# Full detail for each policy that applies to at least one collected account.
policies_out="$work_dir/policies.jsonl"
: >"$policies_out"
while read -r pid; do
  described="$(awsj organizations describe-policy --policy-id "$pid")"
  jq -cn --arg pid "$pid" --argjson d "$described" --slurpfile t "$work_dir/targets/$pid.json" \
    '{id: $pid, describe_policy: $d, list_targets_for_policy: $t[0]}' >>"$policies_out"
done < <(sort -u "$policy_ids")

mkdir -p "$out_dir"
out_file="${out_dir%/}/account-policies-${file_stamp}.json"
jq -n \
  --arg collected_at "$collected_at" \
  --argjson caller_identity "$caller_identity" \
  --argjson organization "$organization" \
  --argjson roots "$roots" \
  --argjson policy_types "$policy_types" \
  --slurpfile accounts "$accounts_out" \
  --slurpfile policies "$policies_out" \
  '{collected_at: $collected_at,
    caller_identity: $caller_identity,
    organization: $organization,
    roots: $roots,
    policy_types: $policy_types,
    accounts: $accounts,
    policies: $policies}' \
  >"$out_file"

echo "Wrote $out_file"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$out_file"
else
  shasum -a 256 "$out_file"
fi

echo
jq -r '
  .accounts[]
  | "Account \(.list_accounts_entry.Id) (\(.list_accounts_entry.Name))"
    + (if .is_management_account then " [management account: SCPs and RCPs do not apply]" else "" end)
    + ": \(.parent_chain | map(.Id) | join(" -> "))",
    (.policies_by_type | to_entries[]
     | "  \(.key): "
       + (if (.value.policies | length) == 0 then "none"
          else (.value.policies | map("\(.policy_name) (\(.policy_id), at \(.attached_at | join(", ")))") | join("; ")) end))' \
  "$out_file"

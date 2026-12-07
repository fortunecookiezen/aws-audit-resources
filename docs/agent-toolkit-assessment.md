# Agent Toolkit for AWS: assessment for the audit skill

*December 2026. Tested against tool version v0.5.12, MCP Proxy for AWS 2.0.0
and AWS CLI 2.43.3. The toolkit changes quickly; recheck the findings below
before relying on them.*

This note looks at whether the audit skill (`skill/`) should use the
[Agent Toolkit for AWS](https://github.com/aws/agent-toolkit-for-aws), what
that would take, and what it would gain. How to install the toolkit is in the
[README](../README.md#agent-toolkit-for-aws-local-installation).

## Summary

Use the toolkit **alongside** the skill, not inside its collection path.

- **Keep `collect_aws_data.py` as the only way a snapshot is made.** The
  toolkit can't run it: the MCP server's script sandbox blocks `boto3`,
  `os`, `sys` and network access (tested below). And the audit depends on
  what the collector gives it: the same code produces the same snapshot,
  each snapshot records the tool version, and retests diff against the
  baseline.
- **The toolkit is worth having for the auditor's follow-up work:**
  questions about the account while reviewing findings, checking an
  exception the client claims, and looking up current AWS documentation.
  Signed as the read-only audit role, it can't change anything.
- **The changes worth making came to about 4.5–7.5 days of work** (see
  [Proposed changes](#proposed-changes)). All four are now done. The gain
  is less time spent on follow-up and more accurate checks, not faster
  collection.

## What the toolkit provides

- **Skills** that coding agents load on demand. Those closest to this work
  are `aws-security` (Security Hub, GuardDuty, Inspector, Macie), `aws-iam`
  and `aws-well-architected-review`.
- **The AWS MCP Server**, which AWS hosts. A local proxy
  (`mcp-proxy-for-aws`) signs requests with your AWS credentials. Its tools:

  | Tool | What it does | Read-only hint |
  |---|---|---|
  | `aws___run_script` | Runs Python in a sandbox AWS hosts, with AWS API access | no |
  | `aws___get_presigned_url` | Makes presigned S3 URLs | no |
  | `aws___get_tasks` | Polls long-running `run_script` tasks | yes |
  | `aws___search_documentation` | Searches AWS documentation, API references and skills | yes |
  | `aws___read_documentation` | Returns a documentation page as markdown | yes |
  | `aws___retrieve_skill` | Returns a toolkit skill's content | yes |
  | `aws___list_regions` | Lists AWS regions | yes |
  | `aws___get_regional_availability` | Says whether a service, API or CloudFormation resource is offered in given regions | yes |

## What we tested

We started the proxy directly (outside any coding agent) with a read-only
role in a test organization's management account. Then we called each tool
through a small MCP client.

| Question | Finding |
|---|---|
| What does `--read-only` keep? | It removes `aws___run_script` and `aws___get_presigned_url`, leaving only the documentation, skill and region tools. **With `--read-only`, the agent can't query the account at all.** Keeping account access read-only is the IAM role's job. |
| Can the sandbox run our Python? | No. Code is checked before it runs, and `import boto3`, `botocore`, `os`, `sys`, `platform` and `urllib`, `__import__()` and `__version__` are all rejected. AWS calls go through a built-in `await call_boto3(service_name=..., operation_name=..., params=..., region_name=...)`. |
| How does `call_boto3` behave? | It takes PascalCase operation names (`ListUsers`), pages through list and describe calls automatically, returns plain JSON with dates as ISO strings, and runs calls in parallel with `asyncio.gather`. Checking `ListDetectors` in three regions, plus three IAM calls, took about 5 seconds. |
| Whose identity makes the calls? | The caller's own: `sts:GetCallerIdentity` in the sandbox returned the signing profile's assumed-role ARN, not an AWS service identity. |
| How much output comes back? | A 200,000-character result came back whole. All of it enters the agent's context. |
| Documentation search | One query returned the current Security Hub CIS support (v1.2.0, v1.4.0, v3.0.0, v5.0.0) with links, in about 3.5 seconds. |
| Regional availability | `aws___get_regional_availability` needs a `regions` list. Five regions for one service took about 14 seconds. |
| What does CloudTrail record? | The same `iam:ListUsers` call, made once through the MCP server and once with the AWS CLI, both appeared within about 2½ minutes. Both events record the caller's own assumed-role session as `userIdentity`, so a call made through MCP can still be traced to the auditor (and to the session name, with the audit role). The MCP call shows `aws-mcp.amazonaws.com` as `userAgent`, `sourceIPAddress` and `userIdentity.invokedBy`, so it's easy to tell apart, but the auditor's own IP address isn't recorded. |

## Proposed changes

| # | Change | Effort | Benefit | Needs the toolkit at audit time? |
|---|---|---|---|---|
| 1 | **Done in v0.5.14** ([#39](https://github.com/fortunecookiezen/aws-audit-resources/pull/39)). Step 2 option C now uses the AWS MCP Server alongside the collector, signed as the same audit-role session, and is no longer a way to build the snapshot. Step 3 is unchanged: option C says when to use the server during the audit. Original proposal: rewrite `SKILL.md` Step 2 option C (today a generic "if an AWS MCP connector is available") and Step 3 to name the toolkit, require the audit-role profile, and say that MCP output is working notes: anything that supports a finding or an exception is collected with the collector or a `skill/scripts/` evidence script. | ½ day | Claude takes one consistent read-only route for follow-up questions instead of improvising AWS CLI calls, and the session name ties each call to the auditor. | Optional |
| 2 | **Done** in [`maintaining-check-mappings.md`](maintaining-check-mappings.md). The first run found nine out-of-date links and a renamed best practice (SEC05-BP02) in `well-architected-security.md`, now fixed. Searching by best-practice ID didn't work; reading the Security Pillar area pages, or searching by title, did. Original proposal: a maintainer step, in `references/` or a checklist in the developer docs, that uses `aws___search_documentation` to recheck `check-catalog.md` and the framework mappings when CIS or AWS services change. | 1 day | Fewer out-of-date mappings and check descriptions. The test query above found Security Hub's supported CIS versions in one call. | No (maintainers only) |
| 3 | **Done.** The collector reads AWS's public SSM parameters (audit role template 3.5 adds `ssm:GetParametersByPath` on them) and falls back to the region data in the pinned boto3 where the role can't. It skips regions where AWS doesn't offer a service, records them as `not_offered`, and the report lists them under Regions. Original proposal: record per-region service availability in the collector, so detection checks don't report a service as missing in a region that doesn't offer it. Use AWS's public SSM parameters (`/aws/service/global-infrastructure/regions/<region>/services/`) through boto3, not the MCP tool, which the collector can't call and which is slower. | 1–2 days | Fewer false findings in newer regions, and the result stays repeatable. | No |
| 4 | **Done.** Matched by Security Hub control ID rather than CIS number, so it needs no mapping between CIS versions and works with any enabled standard (CIS or AWS Foundational Security Best Practices): 46 of the 50 checks have a counterpart, in `skill/scripts/securityhub_map.py`. The collector reads Security Hub's findings for those controls; `run_checks.py` compares them and the report shows the differences in an appendix, without changing any finding. Original proposal: compare `run_checks.py` results with Security Hub CSPM's CIS findings, where the client has the CIS standard turned on: a collector field for Security Hub findings, read through boto3, plus a report section listing where the two disagree. | 2–4 days | A second opinion that catches checks that miss problems or flag non-problems. **Limited:** the skill's CIS checks map to CIS v7.0.0, while Security Hub supports at most v5.0.0, so this needs a mapping between the two CIS versions and covers only controls both versions share. | No |

**All four changes are done** (originally estimated at 4.5–7.5 days).
Changes 3 and 4 came out of this assessment but were built without the
toolkit.

Multi-account follow-up needs no code. List each audited account's
audit-role profile in the proxy's `--profile` option or in
`AWS_MCP_PROXY_PROFILES`, and the agent picks one per call. The README shows
how.

## Not recommended

- **Collecting through `aws___run_script` instead of `collect_aws_data.py`.**
  The collector can't run in the sandbox (see above), so this would mean
  rewriting collection as generated `call_boto3` scripts. Snapshots would
  then depend on what the agent wrote each time, the tool version in each
  snapshot would stop meaning anything, and retest diffs would compare
  differently made data. An all-regions snapshot would also pass through
  the agent's context.
- **Relying on `--read-only` for safety.** It removes account access
  entirely (see above). Use the read-only audit role.
- **Calling the MCP server from the collector or the checks.** They're
  plain Python with boto3, and they don't need it: each MCP feature they
  could use has a direct AWS API (change 3).

## Risks

- **Client data in the agent's context.** Everything the MCP server returns
  goes into the conversation, as does everything Claude reads while running
  the skill. Engagement terms should allow AI-assisted processing, and
  transcripts are engagement data (see `skill/references/evidence-handling.md`).
- **The client may block it.** AWS sets `aws:ViaAWSMCPService` and
  `aws:CalledViaAWSMCP` on calls the MCP server makes, so a client can deny
  agent-made calls in the audit role or an SCP. The collector is unaffected.
  If the client checks the audit role's activity by source IP address,
  calls made through MCP show `aws-mcp.amazonaws.com` rather than the
  auditor's address (see the CloudTrail finding above).
- **Default credentials.** `aws configure agent-toolkit` and the `aws-core`
  Claude Code plugin add an MCP server for all projects, signed with the
  default AWS credentials. An auditor whose default profile can write could
  have the agent make changes. The README says to use the audit-role profile
  and remove the user-wide entry while auditing.
- **A fast-moving dependency.** MCP Proxy for AWS reached 2.0.0 in November
  2026, and sandbox rules such as the blocked imports aren't documented.
  Keep the skill working without the toolkit.

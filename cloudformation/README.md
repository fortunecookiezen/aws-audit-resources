# CloudFormation template for the security audit role

## Role assumption flow

The audit role is deployed into a target/member account and assumed cross-account by a human who has already authenticated through the organization's IAM Identity Center (SSO) in a centralized principal account. Its trust policy restricts who can assume it (a specific SSO permission set/role ARN pattern, plus an optional MFA condition that must stay off for IAM Identity Center users) rather than trusting the whole principal account.

```mermaid
flowchart LR
    subgraph principal["Principal / centralized account (PrincipalAccountId)"]
        user["Human user"]
        sso["IAM Identity Center (org SSO)<br/>issues short-lived creds"]
        permset["Assumed SSO permission set role<br/>arn:...:role/aws-reserved/sso.amazonaws.com/.../AWSReservedSSO_*"]
        user -->|"1. Authenticate<br/>(MFA enforced at sign-in)"| sso
        sso -->|"2. Federated session"| permset
    end

    subgraph target["Target / member account"]
        auditrole["CrossAccountSecurityAuditRole<br/>security-audit-role.yml<br/>Read-only: SecurityAudit, ViewOnlyAccess,<br/>Inspector2, SecurityHub, billing + AI audit"]
        resources["Account resources<br/>EC2, IAM, S3, GuardDuty, Security Hub, ..."]
    end

    permset -->|"3. sts:AssumeRole<br/>StringLike PrincipalArn"| auditrole
    auditrole -->|"4. Read-only review"| resources
```

## security-audit-role.yml

This role incorporates the following AWS Managed permissions to allow access to review service configurations in support of a security reviewer or audit function. This stack is intended to be deployed to support role assumption from a trusted or a centralized IAM account.

- `arn:aws:iam::aws:policy/AmazonInspector2ReadOnlyAccess`
- `arn:aws:iam::aws:policy/AWSSecurityHubReadOnlyAccess`
- `arn:aws:iam::aws:policy/SecurityAudit`
- `arn:aws:iam::aws:policy/job-function/ViewOnlyAccess`

It also grants a supplemental inline read-only policy (`SupplementalReadOnlyAccess`) covering services not fully captured by the managed policies above: notifications, IAM Access Analyzer, Service Discovery, GuardDuty/Macie/Shield/WAFv2/ECR describe-level access, CloudTrail, `sts:GetCallerIdentity`, AWS Organizations/root-access context, AWS developer tools (CodeArtifact, CodeBuild, CodeCommit, CodeDeploy, CodePipeline, CodeConnections, and CodeStar connections and notifications), account/billing/cost visibility, and AI service usage auditing (Bedrock, Bedrock AgentCore, Q Business, Q Developer/CodeWhisperer).

`sts:GetCallerIdentity` was added (`STSCallerIdentity` Sid, template version 3.1) to support the [`skill/`](../skill/SKILL.md) audit skill, whose collector script calls it first to verify the assumed role and resolve the account ID before collecting anything else — neither `SecurityAudit` nor `job-function/ViewOnlyAccess` covers this action.

`organizations:DescribeOrganization`, `iam:ListOrganizationsFeatures`, and `iam:ListEntitiesForPolicy` were added (`OrganizationsRootAccessContext` Sid, template version 3.2) to support the same audit skill's handling of false positives on root-account and full-admin-policy findings:

- `organizations:DescribeOrganization` works from any member account and tells the collector whether the account belongs to an organization at all (org ID, management account ID, feature set) — context the report can show even when the next permission can't be exercised.
- `iam:ListOrganizationsFeatures` only succeeds when called from the Organizations **management account** or an account delegated as IAM's trusted administrator; from a plain member account it fails with `AccountNotManagementOrDelegatedAdministrator`, which the collector treats as expected rather than an error. When it does succeed, it tells the skill whether root credentials are centrally managed via AWS Organizations, so a root user with its credentials deliberately removed org-wide isn't flagged as if it were simply unsecured.
- `iam:ListEntitiesForPolicy` lets the collector record which specific roles/users/groups hold each admin-wildcard (`Action:*`, `Resource:*`) policy, so the skill can flag the actual principal by name instead of just the policy, and a named break-glass/admin role can be excepted without hiding every other attachment.

None of these three grant write access or let the role query any other account's data. See [`skill/references/exceptions-and-exclusions.md`](../skill/references/exceptions-and-exclusions.md) for how the skill uses this.

A `ConsoleReadOnly` Sid (template version 3.3) lets an auditor use the console's Account settings page and see the account's AWS Support plan without permission errors:

- `uxc:GetAccountColor`, `uxc:GetAccountCustomizations`, `uxc:ListServices`, `resource-explorer-2:ListIndexes`, `resource-explorer-2:Search` and `action-recommendations:ListRecommendedActions` are the read-only actions from the AWS managed policy `AWSManagementConsoleBasicUserAccess`, which the console asks for on Account settings. Five read-only `notifications:` actions from the same policy are added to `NotificationsReadOnly`.
- `support:DescribeSupportLevel` and `supportplans:GetSupportPlan` let the console show the account's support plan; `support:DescribeSeverityLevels` answers the same question through the Support API, and is what the skill's collector calls (it fails with `SubscriptionRequiredException` on the Basic and Developer plans).

The rest of `AWSManagementConsoleBasicUserAccess` is deliberately not granted, and the managed policy itself isn't attached: its `cloudshell:` actions create and start CloudShell environments and sessions, and its `q:` actions start Amazon Q conversations. An audit role must not create anything in the account it audits.

`cloudtrail:LookupEvents` was added to the `CloudTrail` Sid (template version 3.4) so the audit skill's collector can read CloudTrail event history, from which it samples recent security-relevant changes for management evidence (see [`skill/references/management-evidence.md`](../skill/references/management-evidence.md)). `job-function/ViewOnlyAccess` may already grant it; it's listed explicitly so the sample doesn't depend on that.

A `ServiceAvailability` Sid (template version 3.5) grants `ssm:GetParametersByPath` on AWS's public parameters under `/aws/service/global-infrastructure/` only. The collector reads from them which regions offer each regional service it checks, so it doesn't query a service where AWS doesn't offer it or report the service missing there. The resource ARN has no account ID, so the statement can't read any parameter stored in the audited account. With a role older than 3.5, the collector uses the region data bundled with its pinned boto3 version instead, and records that in the snapshot.

Template version 3.5 also drops `codestar:List*` from the developer tools statement: AWS discontinued CodeStar in 2024, and IAM no longer recognizes the `codestar:` prefix. `codestar-connections:` and `codestar-notifications:` are still granted. Template version 3.6 renames that statement's Sid from `CodeStar` to `DeveloperTools`, since it covers AWS's developer tools generally; its permissions are unchanged.

### Trust policy (security-audit-role)

The trust policy allows `sts:AssumeRole` from principals in the account identified by the `PrincipalAccountId` parameter (via the `aws:PrincipalAccount` condition, since AWS IAM Identity Center permission set role ARNs contain a generated path segment that can't be referenced directly as an IAM `Principal`). Two additional parameters narrow this further:

- **`TrustedPrincipalArnPattern`** (required) — an `aws:PrincipalArn` `StringLike` pattern that restricts assumption to a specific SSO permission set or role, e.g. `arn:aws:iam::<PrincipalAccountId>:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_YourPermissionSetName_*`. The leading `*` matches with or without the region path segment Identity Center adds when its home region isn't `us-east-1`. Pass `"*"` only if you intentionally want to trust every IAM principal in the account.
- **`RequireMFA`** (default `"false"`) — adds an `aws:MultiFactorAuthPresent` condition. Must be `"false"` if your workforce users access AWS through IAM Identity Center: Identity Center sessions never carry `aws:MultiFactorAuthPresent`, so `"true"` locks every SSO user out of the role. Enforce MFA at Identity Center sign-in instead. Only set it to `"true"` for IAM users or federated principals whose sessions are issued with MFA context.

**`MaxSessionDurationSeconds`** (default `7200`, 3600–43200) sets the role's `MaxSessionDuration`.

### Testing this role in the same account before wiring up cross-account SSO

You don't need a separate centralized account to validate that this role and the audit skill actually work together. Deploy it with **`PrincipalAccountId` set to the same account you're deploying into**, and `TrustedPrincipalArnPattern` matching whatever identity you'll actually be using — the trust policy's conditions don't care whether the assuming principal is in a different account or the same one.

Important detail if you're testing from **CloudShell**: CloudShell itself needs permissions beyond anything this role grants (it's deliberately read-only), so you open CloudShell under your normal console identity first — not as the audit role — and assume the role from inside that CloudShell session to get a scoped, temporary credential set for the actual collection step. Concretely, in the account you're testing against:

1. Sign in to that account's AWS Console and open **CloudShell** there (CloudShell always runs under whatever identity is currently signed in — it can't itself assume a role as a precondition to opening).
2. `aws sts get-caller-identity` to see the exact ARN of that session — use it (or a pattern covering it) as `TrustedPrincipalArnPattern` when you deploy this template.
3. Assume the role, short-lived, for just this test:
   ```bash
   export AUDIT_ROLE_ARN="arn:aws:iam::<account-id>:role/<org_prefix>-CrossAccountSecurityAuditRole"
   export AUDIT_SESSION_NAME="<auditor>-<YYYYMMDD>"   # e.g. jdoe-20261013; see ../skill/SKILL.md Step 2
   eval $(aws sts assume-role --role-arn $AUDIT_ROLE_ARN \
     --role-session-name "$AUDIT_SESSION_NAME" --duration-seconds 900 \
     | jq -r '.Credentials | "export AWS_ACCESS_KEY_ID=\(.AccessKeyId)\nexport AWS_SECRET_ACCESS_KEY=\(.SecretAccessKey)\nexport AWS_SESSION_TOKEN=\(.SessionToken)\n"')
   aws sts get-caller-identity   # confirm the Arn now shows assumed-role/<org_prefix>-CrossAccountSecurityAuditRole/<auditor>-<YYYYMMDD>
   ```
4. Continue with `../skill/SKILL.md` Step 2.3 onward (install boto3, run the collector) using these temporary, scoped credentials rather than your original CloudShell identity — that's what actually exercises the role, not just your own admin access.

Once this works end to end, redeploy (or add a second stack) with `PrincipalAccountId`/`TrustedPrincipalArnPattern` pointed at your real centralized/SSO account for production use.

### Notes (security-audit-role)

- Audit Manager access was removed (the service is being discontinued); the supplemental policy was renamed from `AuditManagerReadOnlyAccess` accordingly, since it's now read-only end to end.
- The legacy `aws-portal:View*` billing action was replaced with the current fine-grained `account`/`billing`/`ce`/`consolidatedbilling`/`cur`/`freetier`/`invoicing`/`payments`/`tax` service actions.
- The stack output is `SecurityAuditRoleArn` (previously the misleadingly named `RootAdminRoleArn`).

## Using this role with the audit skill

The [`skill/`](../skill/SKILL.md) directory at the repo root is a Claude skill that runs an AWS account security audit (against CIS, Well-Architected, SOC 2, or ISO/IEC 27001) using the role deployed by this template as its live-data access path. See `skill/SKILL.md` Step 2 for the full assume-role-and-collect workflow.

## Validating templates

```bash
cfn-lint cloudformation/*.yml
```

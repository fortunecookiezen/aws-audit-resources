# Management evidence

The snapshot shows how the AWS account is configured. A SOC 2 or ISO 27001
auditor also tests whether the organization's security processes actually
run: whether access is reviewed, risks are assessed, vendors are reviewed,
changes are approved, incidents are prepared for and staff are trained.
Management evidence is the set of records that shows this.

It is **informational**. It never changes the audit result (PASS, PASS
WITH CONDITIONS or NOT PASSING), which stays a judgment on the AWS
configuration. The report shows what was provided, what is out of date and
what is missing, and the management letter lists every gap as a matter for
management.

## Turning it on

Management evidence is requested per engagement, in `engagement-info.md`'s
Report Metadata:

```
- Management Evidence: Requested
- Trust Services Categories: Security, Availability
```

- `Management Evidence`: `Requested` turns it on. Blank, absent or
  anything else leaves it off. Engagements that began before this existed
  have no such line and are unaffected. Don't turn it on part way through
  an engagement: agree it at kickoff, like the pass standard.
- `Trust Services Categories` (SOC 2 only): the categories in the SOC 2
  scope. Security is always included. ME-8 and ME-9 are requested only when
  Availability is listed; otherwise the report shows them as Not
  applicable. ISO 27001 requests every item.

It applies to SOC 2 and ISO 27001 (and `--framework all`). For CIS or
Well-Architected, `build_report.py` leaves the section out and warns.

## The items

| ID | Item | What the client provides | SOC 2 | ISO 27001 | Must be no older than |
|---|---|---|---|---|---|
| ME-1 | Policy approval and review | The record of who approved the current Information Security Policy version and when, and of its most recent review | CC1.1, CC5.3 | 5.2, A.5.1 | 365 days |
| ME-2 | Risk assessment | The most recent risk assessment, and the record of its review | CC3.1–CC3.4 | 6.1.2, 8.2 | 365 days |
| ME-3 | User access review | The most recent review of access to the AWS account: reviewer, date, what was found and what changed | CC6.2, CC6.3 | A.5.15, A.5.18 | The policy's period, else 365 days |
| ME-4 | Cloud provider assurance review | The review of AWS's current SOC 2 report (AWS Artifact), with each complementary user entity control (CUEC) mapped to the organization's own control | CC9.2 | A.5.19, A.5.22, A.5.23 | 365 days |
| ME-5 | Third-party access reviews | The risk review of each third party with access to the account (the vendor roles in §3 of the documentation request) | CC9.2 | A.5.19, A.5.20, A.5.22 | The policy's period, else 365 days |
| ME-6 | Change records | The change record for each change in the auditor's sample of security-relevant changes (below) | CC8.1 | A.8.32 | Per sample |
| ME-7 | Incident response plan and test | The plan, its escalation contacts (including how AWS Support is engaged), and the record of its most recent test or tabletop exercise | CC7.3–CC7.5 | A.5.24–A.5.26 | 365 days |
| ME-8 | Backup restore test | The record of the most recent test restore of a production system | A1.2, A1.3 | A.8.13 | 365 days; SOC 2 only with Availability |
| ME-9 | Business continuity and disaster recovery | The BC/DR plan and the record of its most recent test | A1.3, CC9.1 | A.5.29, A.5.30 | 365 days; SOC 2 only with Availability |
| ME-10 | Security awareness training | Records that everyone with access to the AWS account completed training in the period | CC1.4, CC2.2 | A.6.3 | 365 days |

Each record is judged as of the snapshot's collection date. A record older
than its period is **Out of date**. For ME-3 and ME-5, use the period the
organization's own policy sets, when it sets one (for example "access
reviews every six months" → 183 days), and cite the section.

The organization's policy documents themselves are §5 of the documentation
request; ME-1 asks only for the approval and review record, which a policy
document often lacks (a revision history that stops before the current
version is the usual gap).

## ME-6: the change sample

The collector reads the last 90 days of CloudTrail event history for
security-relevant changes (`change_events` in the snapshot): IAM changes
(users, keys, policies, trust policies, MFA, password policy), detection
and logging turned off or changed (GuardDuty, Security Hub, Inspector,
Config, CloudTrail, Access Analyzer), security group ingress, S3 bucket
policies, Block Public Access and encryption, EBS default encryption, and
KMS key disabling and deletion. IAM is looked up in us-east-1, where its
events are recorded; everything else in each collected region. Collect
with `--no-change-events` to skip it (a retest that doesn't need a new
sample); it takes a few minutes with `--all-regions`.

Draw the sample from that snapshot:

```bash
python3 scripts/management_evidence.py sample $AUDIT_DIR/snapshot.json \
    -o $AUDIT_DIR/evidence/management/change-sample-<YYYYMMDD>.json [--size 15]
```

- Failed calls, changes made by AWS services, and the audit's own session
  are left out.
- Every change that can turn off or weaken a control (a detection service
  disabled, logging stopped, MFA deactivated, a key scheduled for deletion)
  and every change made by root is always sampled, up to the sample size.
- The rest are drawn at random, spread across the kinds of change so one
  busy API doesn't fill the sample. The draw is repeatable: it's seeded
  from the account and collection time.

It writes the sample `.json` (which `management-evidence.json` cites, with
its SHA-256) and a `.md` table to send to the client, asking for the
change record behind each change. Send it with the documentation request,
or as soon as the first snapshot is collected.

## Recording it: management-evidence.json

The client's answers go in `management-evidence.json`, next to
`exceptions.json` in `$AUDIT_DIR`, with the documents under
`evidence/management/`. It isn't an exception, so it isn't in the
exceptions file.

```json
{
  "items": [
    {"id": "ME-1", "document": "evidence/management/isp-approval-20260310.pdf",
     "sha256": "…", "record_date": "2026-03-10", "owner": "Head of Engineering",
     "note": "Policy v3.2 approved by the CEO"},
    {"id": "ME-3", "document": "evidence/management/access-review-20260115.xlsx",
     "sha256": "…", "record_date": "2026-01-15", "owner": "Head of Engineering",
     "period_days": 183, "period_source": "Information Security Policy v3.2, section 7.5.5"},
    {"id": "ME-5", "status": "not_provided", "note": "No vendor review yet."},
    {"id": "ME-6", "sample": "evidence/management/change-sample-20260820.json", "sample_sha256": "…",
     "records": [
       {"event_id": "…", "document": "evidence/management/ACME-488.pdf", "sha256": "…",
        "record_date": "2026-06-10", "ticket": "ACME-488"},
       {"event_id": "…", "status": "not_provided", "note": "No change record."}
     ]},
    {"id": "ME-9", "status": "not_applicable", "reason": "No production workloads with availability commitments."}
  ]
}
```

- `record_date` is the date of the record itself (the review, the test,
  the approval), not the date it was sent.
- `period_days` and `period_source` apply to ME-3 and ME-5 only.
- `not_applicable` needs a `reason`; the report prints it. Use it sparingly:
  for SOC 2, ME-8 and ME-9 are already Not applicable when Availability
  isn't in scope.
- An item missing from the file is Not provided.

Check it before building the report:

```bash
python3 scripts/management_evidence.py check $AUDIT_DIR/management-evidence.json \
    --snapshot $AUDIT_DIR/snapshot.json --framework soc2 --categories "Security, Availability"
```

## Statuses

| Status | Meaning |
|---|---|
| Current | Provided, verified, and within its period at the collection date |
| Out of date | Provided and verified, but older than its period |
| Partial | ME-6: change records for some, not all, sampled changes |
| Not provided | Not in the file, marked `not_provided`, or no document named |
| Not verified | The document is missing, doesn't match its SHA-256, or its date isn't YYYY-MM-DD |
| Not applicable | Out of scope (SOC 2 category) or marked `not_applicable` with a reason |

Everything except Current and Not applicable is listed under "Management
evidence missing or out of date" in Matters Communicated to Management and
in the management letter.

## In the report

- Executive Summary: one line, "Management evidence: N of M requested
  item(s) current", noting it doesn't affect the result.
- **Management Evidence** section, after Matters Communicated to
  Management: one row per item with criteria, status, record date, document
  and notes; then the ME-6 sample, one row per sampled change. ME-7's row
  also shows the account's AWS Support plan, read by the collector
  (`support` in the snapshot): Basic or Developer, Business, or Enterprise
  On-Ramp or Enterprise. The plan is context for the incident response plan,
  never a finding.
- Appendix: the evidence file's name.

## What not to accept

- A policy, procedure or template in place of a record. ME-3 needs the
  review that was done, not the procedure for doing one.
- A record dated after the collection date to cover a gap at collection.
  Record it as Out of date or Not provided now, and let the next retest
  pick up the new record.
- A blanket "all changes go through our CI/CD pipeline" for ME-6. The
  pipeline run or pull request for each sampled change is the record; a
  change made by hand (an access key without MFA turning off Security Hub)
  usually has none, and that's the finding.

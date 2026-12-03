# Engagement Information

*Copy this file to `engagement-info.md` in the engagement directory
(`$AUDIT_DIR`, see `evidence-handling.md`), alongside `exceptions.json`
and the snapshot/findings files. `scripts/build_report.py` reads it
directly and prints its contents on the report's cover page and in the
Testing Narrative table - fill it in before the first report build, and
keep updating it as the engagement progresses (see
`remediation-and-retesting.md`, "Finalizing," for when and how to flip
Report Status to FINAL).*

*The sections "Report Metadata," "Testing Narrative" and "Auditor
Observations" are machine-parsed - keep their exact format (the `- Key:
Value` bullet style, the markdown tables). Only the values change. Add
anything else you want a human reader to see as ordinary markdown
elsewhere in the file; the builder ignores everything outside these
sections. Delete this intro block before filling the file in.*

## Report Metadata

- Report Status: DRAFT
- Report Variant Note:
- Operating Regions:
- Pass Criteria:
- Below-Threshold Findings:
- Conditional Pass:
- Management Evidence: Requested
- Trust Services Categories: Security
- Auditor Name:
- Auditor Title:
- Auditor Organization:
- Auditor Contact:
- Account/Engagement Owner:
- Primary Contact:
- Confidentiality Notice:

*Field notes:*
- *`Report Status` is either `DRAFT` or `FINAL` (case-insensitive), exactly.
  Every report built while this says `DRAFT` is labeled and filed as a
  draft - title, cover banner, page header, and output filename all say so.
  Only change it to `FINAL` as the explicit finalization step described in
  `remediation-and-retesting.md`.*
- *`Report Variant Note` is free text shown under the title (e.g. "Reissued
  with an auditor-reviewed exceptions file applied (see Section 3)" or
  "Retest 1 - post-remediation (see Section 6, Evidence handling)"). Leave
  it blank for a first-pass report.*
- *`Operating Regions` lists the AWS regions the client runs workloads in,
  comma-separated (e.g. `us-east-1, us-east-2`), as confirmed with the
  client at kickoff. `run_checks.py` reads it: outside these regions,
  region-level controls such as GuardDuty become Informational advisories, and
  anything found there is reported under Regional Footprint whatever its
  own compliance. Still collect with `--all-regions`, or strays can't be
  found. Leave it blank to treat every collected region as operating. If
  you change it, run `run_checks.py` again before building the report;
  `build_report.py` warns when the two disagree.*
- *`Pass Criteria` names the lowest severity that must be remediated for the
  audit to pass: `Critical`, `High`, `Medium` or `Low`. Blank means the
  default, `Medium`: Critical, High and Medium findings must be remediated
  and verified by retest, and Low findings remediated or risk-accepted.
  Agree it with the client at kickoff, and don't change it once findings
  exist. `run_checks.py` reads it, and the report and management letter
  state the result against it (see `check-catalog.md`, "Audit result").*
- *`Below-Threshold Findings` says what an open finding below the `Pass
  Criteria` threshold does to the result: `Remediate or accept` (blank
  means this, the default) blocks a pass until each one is remediated or
  risk-accepted; `Communicate` lets them stand open, without blocking, and
  lists them for management in the report and management letter. Agree it
  with the client at kickoff together with `Pass Criteria`, and don't
  change it once findings exist. With `Pass Criteria: Low` nothing is below
  the threshold, so it has no effect.*
- *`Conditional Pass` is `Allowed` or `Not allowed` (blank means not
  allowed). When allowed, a risk-accepted finding at the `Pass Criteria`
  severity with an approved remediation plan (`remediation_plan` in
  `exceptions.json`, due within 180 days) doesn't block: the result is
  PASS WITH CONDITIONS, and the plan's due date is a commitment management
  signs in the management letter. Agree it with the client like the
  settings above.*
- *`Management Evidence`: `Requested` asks the client for the records that
  show its security processes operate (access reviews, risk assessment,
  vendor reviews, change records for a sample of CloudTrail changes,
  incident response, training) and reports them in their own section and
  in the management letter. Informational only: it never changes the audit
  result. It applies to SOC 2 and ISO 27001; for CIS or Well-Architected,
  leave it blank. Blank or absent means not requested. Agree it at kickoff
  and don't turn it on part way through an engagement. See
  `management-evidence.md`.*
- *`Trust Services Categories` (SOC 2 only) lists the categories in the
  SOC 2 scope, comma-separated: `Security` (always included),
  `Availability`, `Confidentiality`, `Processing Integrity`, `Privacy`.
  With `Availability`, management evidence also asks for the backup
  restore test and BC/DR plan (ME-8, ME-9).*
- *`Auditor Name/Title/Organization/Contact` identify who performed the
  audit and produced the report - printed as a "Prepared By" block on the
  cover page. `Auditor Contact` is email and/or phone, whichever the auditor
  wants printed.*
- *`Account/Engagement Owner` and `Primary Contact` identify who owns the
  audited account / is the point of contact for the engagement - these can
  be the same person as the auditor (e.g. a self-audit) or different (e.g.
  a consultant auditing a client's account).*
- *`Confidentiality Notice` replaces the default notice printed on the
  report cover and the management letter. Leave it blank for the default,
  which names the account and the document owners (the
  `Account/Engagement Owner`, without the email address, and the
  `Auditor Organization`) and prohibits copying, distribution or
  disclosure without their written permission. Every page footer also
  carries a short confidentiality line. The notice can't be turned off.*

## Testing Narrative

*One row per milestone. Write `Date` as YYYY-MM-DD (for example,
2026-10-08); the report prints it exactly as written, and `build_report.py`
warns about any date in another format. Leave `Date` blank for a milestone that hasn't
happened yet - the report shows it as "Pending" rather than inventing a
date. Add a row only if you need an extra milestone beyond the five below;
don't remove any of the five, even if blank. The tool version each run used
is recorded automatically in its snapshot, findings and report appendix;
note it here only when it changes between runs, since findings depend on the
code as well as the account.*

| Milestone | Date (YYYY-MM-DD) | By | Notes |
|---|---|---|---|
| Test Start |  |  |  |
| Test Completion |  |  |  |
| Findings Draft |  |  |  |
| Findings Review |  |  |  |
| Findings Completion |  |  |  |

*Milestone definitions:*
- *Test Start / Test Completion - when data collection (`collect_aws_data.py`)
  and the first full check run (`run_checks.py`) began and ended for this
  engagement.*
- *Findings Draft - when the first report was built from those findings
  (`Report Status: DRAFT`).*
- *Findings Review - when someone (the account/engagement owner, a second
  auditor, or both) reviewed the draft findings - record who in `By`.*
- *Findings Completion - when the findings are considered settled: every
  open finding is either remediated-and-retested-clean or explicitly
  risk-accepted via `exceptions.json` (see `accepting-findings-process.md`).
  This is normally the same moment `Report Status` flips to `FINAL`.*

## Auditor Observations

*Matters you report to management that no check produces, because the
checks only see the account as it was at collection: a security control
turned off and back on between collections, a change made without
approval, administrative work done with long-lived credentials. One row
per observation. The report prints them under Matters Communicated to
Management, and the management letter lists them for sign-off. They never
change the audit result. Write `Date` as YYYY-MM-DD: when the thing
observed happened or was found. State facts and their source (for
example CloudTrail), not intent. Tell the client before the letter goes
out that it will include the observation. Leave the placeholder row's
Observation blank if there are none; the builder skips rows without
one.*

| Date (YYYY-MM-DD) | Observation | Recommendation |
|---|---|---|
|  |  |  |

## Additional Notes

*Free-text space for anything else about this engagement's timeline,
scope, or methodology that doesn't fit the table above.*

## Archive

*Fill in the destination at kickoff, when you choose where the evidence
will go, and the rest at close-out (`evidence-handling.md`, "Closing out an
engagement"). An archive can't record its own SHA-256 or where it's stored,
so those go in the engagement register, outside the archive; this section
is the record from inside it.*

- Destination: *(private engagement repository URL and tag, or "encrypted archive" and the evidence store it goes to)*
- Encryption key: *(age recipient or GPG key ID; "n/a" for a repository)*
- Retention period:
- Delete by (YYYY-MM-DD):
- Archived by and date (YYYY-MM-DD):

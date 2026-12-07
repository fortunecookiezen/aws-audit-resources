# Rechecking the check catalog and framework mappings

Maintainers only. Each check in [`check-catalog.md`](../skill/references/check-catalog.md)
cites controls in four frameworks, and its pass and fail rules depend on how
AWS services behave. Both drift: CIS renumbers controls, AWS renames and
moves Well-Architected best practices, and AWS changes service defaults.
This procedure rechecks them, using the documentation tools of the AWS MCP
Server ([Agent Toolkit for AWS](../README.md#agent-toolkit-for-aws-local-installation))
where they help.

## When to run it

- A new CIS AWS Foundations Benchmark version, or a new edition of SOC 2's
  Trust Services Criteria or ISO/IEC 27001.
- A change to the Well-Architected Security Pillar (its "Document revisions"
  page lists them).
- An AWS change that affects a check: a new default (for example, a setting
  that becomes on by default), a renamed API field, or a service that
  reaches new regions.
- Before a minor release that adds or changes checks.
- Otherwise, about every six months.

## What AWS documentation can and can't confirm

| Item | Confirm with |
|---|---|
| Well-Architected IDs, titles and links (`SECxx-BPyy`, `RELxx-BPyy`) | AWS documentation, through the MCP server or a browser |
| AWS service behavior and defaults that checks rely on | AWS documentation |
| CIS versions that Security Hub CSPM supports | AWS documentation |
| Which regions offer a service | AWS documentation (`aws___get_regional_availability`) |
| CIS control IDs and text | **The CIS benchmark PDF only.** AWS docs cover older CIS versions through Security Hub and don't confirm v7.0.0 numbering. |
| SOC 2 criteria | **The AICPA Trust Services Criteria only.** |
| ISO/IEC 27001 Annex A controls | **The ISO standard only.** |

Don't change a CIS, SOC 2 or ISO reference on the strength of an AWS page or
an agent's answer. Check it against the source document.

## Set up the documentation tools

The documentation tools need no AWS credentials. Add a docs-only server for
this repository:

```bash
claude mcp add aws-docs --scope local -- \
  uvx mcp-proxy-for-aws@latest https://aws-mcp.us-east-1.api.aws/mcp --skip-auth --read-only
```

`--read-only` leaves only the documentation, skill and region tools, and
`--skip-auth` stops the proxy signing requests, so no AWS account is
involved. If Claude Code reports that `uvx` can't be found, give its full
path (`command -v uvx`).

Things learned in the first run (December 2026):

- **Search by title, not by ID.** `aws___search_documentation` with a bare ID
  such as `SEC02-BP03` returns unrelated pages. Searching for the title,
  such as `Secure account root user and properties`, returns the
  best-practice page first.
- **Read the area pages to list IDs and titles.** Each Security Pillar area
  page ends with a "Best practices" list, for example
  `https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/identity-management.html`
  for SEC02. One `aws___read_documentation` call per area gives every
  current ID and title.
- **Link to `latest/security-pillar/` pages.** Best-practice pages under
  `wellarchitected/latest/framework/` return 404. The same file name under
  `wellarchitected/latest/security-pillar/` works.

## Procedure

Work on a branch, as for any change.

### 1. List what the skill cites

```bash
grep -ohE '(SEC|REL)[0-9]{2}-BP[0-9]{2}' skill/references/check-catalog.md \
  skill/references/well-architected-security.md | sort -u
```

Then confirm that the catalog and `run_checks.py` agree. Run this from
`skill/` with the virtual environment active. It prints nothing but the two
counts when they match (the catalog writes `—` where `CHECKS_META` gives a
"Not in … scope" phrase, and those are treated as equal):

```bash
python3 - <<'PY'
import re, sys
sys.path.insert(0, "scripts"); import run_checks as rc
fw = ("cis", "well_architected", "soc2", "iso27001")
cat = {}
for line in open("references/check-catalog.md"):
    m = re.match(r"\| `(\w+)`[^|]*\|[^|]*\|[^|]*\|" + r" ([^|]*) \|" * 4, line)
    if m:
        cat[m.group(1)] = [re.sub("[⁰¹²³⁴⁵⁶⁷⁸⁹]", "", v).strip() for v in m.groups()[1:]]
meta = {k: [v["refs"].get(f) or "—" for f in fw] for k, v in rc.CHECKS_META.items()}
print(len(cat), "catalog rows,", len(meta), "CHECKS_META entries")
for k in sorted(set(cat) ^ set(meta)):
    print("only in one:", k)
for k in sorted(set(cat) & set(meta)):
    for f, a, b in zip(fw, cat[k], meta[k]):
        same = a == b or (a == "—" and b.startswith("Not ")) or b.startswith(a + " (")
        if not same:
            print(k, f, "catalog:", a, "CHECKS_META:", b)
PY
```

### 2. Recheck the Well-Architected references

For each Security Pillar area the skill cites (SEC01 security foundations,
SEC02 identity management, SEC03 permissions management, SEC04 detection,
SEC05 protecting networks, SEC06 protecting compute, SEC08 data at rest,
SEC09 data in transit, SEC11 application security) and the Reliability
Pillar's REL09 (back up data):

1. Read the area page and note each ID and title.
2. Confirm that every ID from step 1 is still listed, and that the title in
   [`well-architected-security.md`](../skill/references/well-architected-security.md)
   matches.
3. Read each best-practice page linked from that reference, and fix links
   that fail or redirect.
4. Where a title or a page's scope has changed, decide whether the checks
   mapped to it still fit. Change the mapping in the catalog, `CHECKS_META`
   and the reference together.

### 3. Recheck AWS behavior the checks rely on

For each check added or changed since the last review, and for any AWS
announcement that touches one, search for the setting and read the page.
Look for changes in:

- defaults (a check that reports a missing setting may now pass by default);
- API fields and values the collector reads;
- what the console or CIS now calls the setting;
- region coverage of detection services (GuardDuty, Inspector, Security Hub,
  Config), with `aws___get_regional_availability`.

Record what changed and what you did about it in the review log below.

### 4. Recheck the Security Hub CSPM counterparts

`skill/scripts/securityhub_map.py` maps checks to Security Hub control IDs
for the comparison `run_checks.py` makes. Read the Security Hub controls
reference page for each service it names (for example
`https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html`)
and confirm that each control still exists, its title still tests what the
check tests, and its parameter defaults (such as `CloudWatch.16`'s
`minRetentionTime` of 365 days, or `RDS.11`'s `backupRetentionMinimum` of
7) still match the check's threshold. Add a scope note where they cover
different resources. Look for new controls that match a check without one.

Also record which CIS versions Security Hub supports (the "Version
comparison" table on
`https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html`
maps each control to its CIS requirement in each version).

### 5. Recheck CIS, SOC 2 and ISO references by hand

With the source documents:

- every CIS ID in the catalog, starting with those marked ⁵ (renumbered and
  not yet confirmed against v7.0.0), and [`cis-aws-foundations.md`](../skill/references/cis-aws-foundations.md);
- the SOC 2 and ISO columns against
  [`soc2-mapping.md`](../skill/references/soc2-mapping.md) and
  [`iso27001-mapping.md`](../skill/references/iso27001-mapping.md), when either
  framework publishes a new edition.

### 6. Make the changes and release

Keep the catalog, `CHECKS_META`, `CHECK_FUNCS` and the collector in lockstep
(see the top of `check-catalog.md`), and rerun the comparison in step 1.
Follow the [release rules](../README.md#releases): a corrected link or title
in a reference is a patch release; a changed mapping in `CHECKS_META` or a
changed check is a minor release. Add an entry to the review log.

## Asking Claude to run it

With the `aws-docs` server added, in a clone of this repository:

> Follow docs/maintaining-check-mappings.md steps 1 to 4. Use the aws-docs MCP
> server's read and search tools. Report each Well-Architected ID the skill
> cites with its current title and whether the reference's title and link
> match, every broken or redirected link, any AWS default or regional change
> that affects a check, whether each control in skill/scripts/securityhub_map.py still exists and
> tests the same thing, and Security Hub's supported CIS versions, each with
> the URL you read. Don't edit files and don't change any CIS, SOC 2 or ISO
> reference.

Review what it reports before changing anything. Step 5 stays manual.

## Review log

### December 2026 (v0.5.14)

Steps 1, 2 and 4, through the docs-only MCP server (MCP Proxy for AWS
2.0.0). Steps 3 and 5 not run.

- **Catalog and `CHECKS_META` agree:** 50 checks in each, with the same
  references.
- **All 23 cited IDs still exist** (21 Security Pillar, plus REL09-BP01 and
  REL09-BP03).
- **SEC05-BP02 has a new title:** "Control traffic flow within your network
  layers" (was "Control traffic at all layers"). The scope still covers
  security groups and NACLs, so the mapping stays; the reference now uses the
  new title.
- **Nine links in `well-architected-security.md` were out of date:** seven
  `latest/framework/` pages returned 404, and two pointed at the 2023-04-10
  edition. All now point at `latest/security-pillar/` pages and load.
- **Security Hub CSPM supports CIS v1.2.0, v1.4.0, v3.0.0 and v5.0.0.**
- **For a later review:** `rds_deletion_protection` maps to REL09-BP01
  ("Identify and back up all data that needs to be backed up…"), a loose
  fit, since deletion protection isn't a backup.

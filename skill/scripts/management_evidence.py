#!/usr/bin/env python3
"""
management_evidence.py — the management evidence an organization provides
alongside the AWS snapshot: the records that show its security processes
run (access reviews, risk assessment, vendor reviews, change control,
incident response, training). See references/management-evidence.md.

Management evidence is informational. It never changes the audit result;
the report and management letter show what was provided, what is out of
date and what is missing. An engagement turns it on in engagement-info.md
(`Management Evidence: Requested`); without that line nothing is
requested or reported, so engagements begun before this existed are
unaffected.

Two commands:

    # Draw the ME-6 sample of security-relevant changes from a snapshot's
    # CloudTrail change events, for the client to supply change records.
    # Writes the .json the evidence file cites, and a .md to send.
    python3 management_evidence.py sample $AUDIT_DIR/snapshot.json \\
        -o $AUDIT_DIR/evidence/management/change-sample-20270115.json

    # Check management-evidence.json and print each item's status as of
    # the snapshot's collection date, before building the report.
    python3 management_evidence.py check $AUDIT_DIR/management-evidence.json \\
        --snapshot $AUDIT_DIR/snapshot.json --framework soc2 --categories "Security, Availability"

build_report.py imports this module and calls evaluate().
"""

import argparse
import hashlib
import json
import os
import random
import re
import sys
from datetime import date, datetime, timezone

FILENAME = "management-evidence.json"
DEFAULT_PERIOD_DAYS = 365
DEFAULT_SAMPLE_SIZE = 15

# One entry per item: what the client provides, the criteria it supports,
# and how recent it must be. "categories" limits a SOC 2 item to
# engagements whose Trust Services Categories include one of them; ISO
# 27001 requests every item (its Annex A covers them all).
ITEMS = [
    {"id": "ME-1", "title": "Policy approval and review",
     "request": "The record of who approved the current Information Security Policy version and when, and of "
                "its most recent review.",
     "soc2": "CC1.1, CC5.3", "iso27001": "5.2, A.5.1", "period_days": DEFAULT_PERIOD_DAYS},
    {"id": "ME-2", "title": "Risk assessment",
     "request": "The most recent risk assessment, and the record of its review.",
     "soc2": "CC3.1, CC3.2, CC3.3, CC3.4", "iso27001": "6.1.2, 8.2", "period_days": DEFAULT_PERIOD_DAYS},
    {"id": "ME-3", "title": "User access review",
     "request": "The most recent review of access to the AWS account: who reviewed it, when, what was found and "
                "what was changed.",
     "soc2": "CC6.2, CC6.3", "iso27001": "A.5.15, A.5.18", "period_days": DEFAULT_PERIOD_DAYS,
     "policy_period": True},
    {"id": "ME-4", "title": "Cloud provider assurance review",
     "request": "The review of AWS's current SOC 2 report (from AWS Artifact), with each complementary user "
                "entity control (CUEC) it lists mapped to the organization's own control.",
     "soc2": "CC9.2", "iso27001": "A.5.19, A.5.22, A.5.23", "period_days": DEFAULT_PERIOD_DAYS},
    {"id": "ME-5", "title": "Third-party access reviews",
     "request": "The risk review of each third party with access to the AWS account (the vendor roles in "
                "section 3 of the documentation request).",
     "soc2": "CC9.2", "iso27001": "A.5.19, A.5.20, A.5.22", "period_days": DEFAULT_PERIOD_DAYS,
     "policy_period": True},
    {"id": "ME-6", "title": "Change records",
     "request": "The change record (request, approval, and testing where applicable) for each change in the "
                "auditor's sample of security-relevant changes, drawn from CloudTrail.",
     "soc2": "CC8.1", "iso27001": "A.8.32", "period_days": None},
    {"id": "ME-7", "title": "Incident response plan and test",
     "request": "The incident response plan, its escalation contacts (including how AWS Support is engaged), "
                "and the record of its most recent test or tabletop exercise.",
     "soc2": "CC7.3, CC7.4, CC7.5", "iso27001": "A.5.24, A.5.25, A.5.26", "period_days": DEFAULT_PERIOD_DAYS},
    {"id": "ME-8", "title": "Backup restore test",
     "request": "The record of the most recent test restore of a production system from backup.",
     "soc2": "A1.2, A1.3", "iso27001": "A.8.13", "period_days": DEFAULT_PERIOD_DAYS,
     "categories": ("Availability",)},
    {"id": "ME-9", "title": "Business continuity and disaster recovery",
     "request": "The business continuity / disaster recovery plan, and the record of its most recent test.",
     "soc2": "A1.3, CC9.1", "iso27001": "A.5.29, A.5.30", "period_days": DEFAULT_PERIOD_DAYS,
     "categories": ("Availability",)},
    {"id": "ME-10", "title": "Security awareness training",
     "request": "Records showing that everyone with access to the AWS account completed security awareness "
                "training within the period.",
     "soc2": "CC1.4, CC2.2", "iso27001": "A.6.3", "period_days": DEFAULT_PERIOD_DAYS},
]
ITEM_BY_ID = {i["id"]: i for i in ITEMS}
FRAMEWORKS = ("soc2", "iso27001")
TRUST_SERVICES_CATEGORIES = ("Security", "Availability", "Confidentiality", "Processing Integrity", "Privacy")

# Statuses. Everything but Current and Not applicable is a matter for
# management.
CURRENT, OUT_OF_DATE, PARTIAL = "Current", "Out of date", "Partial"
NOT_PROVIDED, NOT_VERIFIED, NOT_APPLICABLE = "Not provided", "Not verified", "Not applicable"
PROVIDED = "Provided"  # a sampled change with its record (ME-6)
MATTERS = (OUT_OF_DATE, PARTIAL, NOT_PROVIDED, NOT_VERIFIED)

# ME-6 sampling. Changes that turn off detection or logging, weaken root or
# MFA protection, or were made by root are always in the sample (up to its
# size): a change that removes a control is the one most in need of a
# change record.
ALWAYS_SAMPLED = {
    "DeleteDetector", "UpdateDetector", "DisassociateFromAdministratorAccount", "DisableSecurityHub",
    "BatchDisableStandards", "Disable", "StopConfigurationRecorder", "DeleteConfigurationRecorder",
    "DeleteDeliveryChannel", "StopLogging", "DeleteTrail", "DeleteAnalyzer", "DeactivateMFADevice",
    "DeleteVirtualMFADevice", "DeleteAccountPasswordPolicy", "DisableEbsEncryptionByDefault",
    "ScheduleKeyDeletion", "DisableKey",
}


def _parse_date(value):
    try:
        return date.fromisoformat(str(value)) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(value or "")) else None
    except ValueError:
        return None


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_categories(value):
    """Trust Services Categories from engagement-info.md: comma-separated,
    Security always included. Returns (categories, warnings)."""
    cats, warnings = ["Security"], []
    for raw in (value or "").split(","):
        name = raw.strip()
        if not name:
            continue
        match = next((c for c in TRUST_SERVICES_CATEGORIES if c.lower() == name.lower()), None)
        if match is None:
            warnings.append(f"Trust Services Categories: unknown category {name!r} ignored "
                            f"(expected {', '.join(TRUST_SERVICES_CATEGORIES)}).")
        elif match not in cats:
            cats.append(match)
    return cats, warnings


def is_requested(value):
    """True when engagement-info.md's Management Evidence setting asks for it."""
    return (value or "").strip().lower() in ("requested", "yes")


def items_in_scope(framework, categories):
    """[(item, reason_not_in_scope or None)] for the framework."""
    out = []
    for item in ITEMS:
        reason = None
        if framework == "soc2" and item.get("categories") and not set(item["categories"]) & set(categories):
            reason = (f"{' or '.join(item['categories'])} is not among the engagement's Trust Services "
                      "Categories")
        out.append((item, reason))
    return out


def criteria(item, framework):
    if framework == "all":
        return f"SOC 2 {item['soc2']}; ISO 27001 {item['iso27001']}"
    return item.get(framework, "")


def _check_document(base_dir, document, sha256):
    """A reason the document can't be relied on, or None."""
    if not document:
        return "no document named"
    path = os.path.join(base_dir, document)
    if not os.path.isfile(path):
        return f"{document} not found next to {FILENAME}"
    if not sha256:
        return f"no sha256 recorded for {document}"
    if _sha256(path) != str(sha256).lower():
        return f"{document} doesn't match its sha256"
    return None


def load(path):
    """The parsed evidence file, or raise ValueError."""
    with open(path) as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("items", []), list):
        raise ValueError(f"{path}: expected an object with an \"items\" list")
    return data


def _evaluate_sample(entry, base_dir):
    """ME-6: (status, detail, rows, warnings). rows: one per sampled change."""
    warnings = []
    sample_path = entry.get("sample")
    problem = _check_document(base_dir, sample_path, entry.get("sample_sha256"))
    if problem:
        return NOT_VERIFIED, f"Change sample: {problem}.", [], [f"ME-6: {problem}."]
    with open(os.path.join(base_dir, sample_path)) as f:
        sample = json.load(f)
    records = {r.get("event_id"): r for r in entry.get("records") or [] if isinstance(r, dict)}
    unknown = sorted(set(records) - {e["event_id"] for e in sample.get("events", [])})
    if unknown:
        warnings.append(f"ME-6: record(s) for event(s) not in the sample ignored: {', '.join(map(str, unknown))}.")
    rows, provided, unverified = [], 0, 0
    for event in sample.get("events", []):
        record = records.get(event["event_id"])
        if not record or record.get("status") == "not_provided":
            status, detail = NOT_PROVIDED, (record or {}).get("note", "")
        else:
            problem = _check_document(base_dir, record.get("document"), record.get("sha256"))
            if not problem and not _parse_date(record.get("record_date")):
                problem = f"record_date {record.get('record_date')!r} is not a YYYY-MM-DD date"
            if problem:
                status, detail = NOT_VERIFIED, problem
                unverified += 1
                warnings.append(f"ME-6 record for {event['event_id']}: {problem}.")
            else:
                status = PROVIDED
                detail = "; ".join(x for x in (record.get("ticket") and f"ticket {record['ticket']}",
                                               record.get("note")) if x)
                provided += 1
        rows.append({"event": event, "status": status, "detail": detail,
                     "document": (record or {}).get("document", ""),
                     "record_date": (record or {}).get("record_date", "")})
    total = len(rows)
    if total == 0:
        return CURRENT, "The sample drawn from CloudTrail contained no security-relevant changes.", rows, warnings
    if provided == total:
        status = CURRENT
    elif provided == 0 and unverified == 0:
        status = NOT_PROVIDED
    elif provided == 0:
        status = NOT_VERIFIED
    else:
        status = PARTIAL
    detail = (f"Change records for {provided} of {total} sampled change(s), drawn from "
              f"{sample.get('population', '?')} change event(s) between {sample.get('window_start', '?')[:10]} "
              f"and {sample.get('window_end', '?')[:10]}.")
    return status, detail, rows, warnings


def evaluate(path, framework, categories, as_of, support=None):
    """Evaluate a management-evidence.json (path may be None or missing:
    everything is then Not provided). Returns (rows, sample_rows, warnings).
    rows: one per item, {id, title, criteria, status, record_date,
    document, owner, period, detail}. as_of: the date the evidence is
    judged at (the snapshot's collection date). support: the snapshot's
    "support" section, shown on ME-7."""
    warnings = []
    entries = {}
    base_dir = os.path.dirname(os.path.abspath(path)) if path else ""
    if path and os.path.exists(path):
        data = load(path)
        for entry in data.get("items", []):
            item_id = (entry or {}).get("id")
            if item_id not in ITEM_BY_ID:
                warnings.append(f"{FILENAME}: unknown item {item_id!r} ignored.")
            elif item_id in entries:
                warnings.append(f"{FILENAME}: {item_id} appears more than once; the first entry is used.")
            else:
                entries[item_id] = entry
    else:
        warnings.append(f"Management evidence is requested but {path or FILENAME} was not found, so every item "
                        "is reported as Not provided.")
    rows, sample_rows = [], []
    for item, out_of_scope in items_in_scope(framework, categories):
        entry = entries.get(item["id"]) or {}
        row = {"id": item["id"], "title": item["title"], "criteria": criteria(item, framework),
               "record_date": entry.get("record_date", ""), "document": entry.get("document", ""),
               "owner": entry.get("owner", ""), "period": "", "detail": entry.get("note", "")}
        if out_of_scope:
            row.update(status=NOT_APPLICABLE, detail=f"Not requested: {out_of_scope}.")
        elif entry.get("status") == "not_applicable":
            if not entry.get("reason"):
                warnings.append(f"{item['id']}: not_applicable needs a reason; reported as Not provided.")
                row["status"] = NOT_PROVIDED
            else:
                row.update(status=NOT_APPLICABLE, detail=entry["reason"])
        elif item["id"] == "ME-6" and entry.get("status") != "not_provided" and entry.get("sample"):
            row["status"], row["detail"], sample_rows, w = _evaluate_sample(entry, base_dir)
            warnings += w
        elif not entry or entry.get("status") == "not_provided" or not entry.get("document"):
            row["status"] = NOT_PROVIDED
        else:
            row.update(_dated_status(item, entry, base_dir, as_of, warnings))
        if item["id"] == "ME-7" and support:
            plan = support_plan_text(support)
            if plan:
                row["detail"] = "; ".join(x for x in (row["detail"], plan) if x)
        rows.append(row)
    return rows, sample_rows, warnings


def _dated_status(item, entry, base_dir, as_of, warnings):
    problem = _check_document(base_dir, entry.get("document"), entry.get("sha256"))
    record_date = _parse_date(entry.get("record_date"))
    if not problem and not record_date:
        problem = f"record_date {entry.get('record_date')!r} is not a YYYY-MM-DD date"
    period, source = item["period_days"], "default"
    if entry.get("period_days") is not None:
        if not item.get("policy_period"):
            warnings.append(f"{item['id']}: period_days applies only to ME-3 and ME-5; the default is used.")
        elif isinstance(entry["period_days"], int) and entry["period_days"] > 0 and entry.get("period_source"):
            period, source = entry["period_days"], entry["period_source"]
        else:
            warnings.append(f"{item['id']}: period_days must be a whole number of days greater than 0, with "
                            "period_source naming the policy section; the default is used.")
    period_text = f"{period} days" + (f" ({source})" if source != "default" else "")
    if problem:
        warnings.append(f"{item['id']}: {problem}.")
        return {"status": NOT_VERIFIED, "period": period_text,
                "detail": "; ".join(x for x in (problem, entry.get("note")) if x)}
    age = (as_of - record_date).days if as_of else 0
    status = OUT_OF_DATE if age > period else CURRENT
    detail = entry.get("note", "")
    if status == OUT_OF_DATE:
        detail = "; ".join(x for x in (f"{age} days old at collection, more than {period}", detail) if x)
    return {"status": status, "period": period_text, "detail": detail}


def support_plan_text(support):
    plan = (support or {}).get("plan")
    if not plan:
        return ""
    text = f"AWS Support plan: {plan}"
    if (support or {}).get("api_available") is False:
        text += " (no technical support cases on Basic; Developer has business-hours email only)"
    return text


# ---------------------------------------------------------------------------
# ME-6 sampling
# ---------------------------------------------------------------------------

def _eligible(event, auditor_arn):
    """A change the client should hold a change record for: it succeeded,
    and a person or their automation made it (not an AWS service, and not
    the audit's own session)."""
    if event.get("error_code"):
        return False
    if event.get("identity_type") == "AWSService":
        return False
    if auditor_arn and event.get("principal_arn") == auditor_arn:
        return False
    return True


def draw_sample(snapshot, size=DEFAULT_SAMPLE_SIZE, seed=None):
    """(sample dict, warnings). Deterministic for a given snapshot unless a
    seed is given."""
    warnings = []
    changes = snapshot.get("change_events")
    if not changes:
        raise ValueError("the snapshot has no change_events (collected before v0.5.8, or with "
                         "--no-change-events): collect again to draw a sample")
    events = [e for e in changes.get("events", []) if _eligible(e, snapshot.get("caller_arn"))]
    for t in changes.get("truncated", []):
        warnings.append(f"{t['event_name']} in {t['region']}: more than {t['limit']} events; only the most "
                        "recent were collected, so older ones can't be sampled.")
    if seed is None:
        seed = f"{snapshot.get('account_id')}-{snapshot.get('collected_at')}"
    rng = random.Random(str(seed))
    events.sort(key=lambda e: (e["event_time"], e["event_id"]))
    always = [e for e in events if e["event_name"] in ALWAYS_SAMPLED or e.get("identity_type") == "Root"]
    chosen = []
    for e in always[:size]:
        chosen.append(dict(e, selected="Always sampled: can turn off or weaken a control, or made by root"))
    if len(always) > size:
        warnings.append(f"{len(always)} control-removing or root changes; the sample holds the first {size}. "
                        "Increase --size to include them all.")
    # Fill the rest across event names in turn, so one busy API (security
    # group rules) doesn't crowd out the others.
    always_ids = {e["event_id"] for e in always}
    by_name = {}
    for e in events:
        if e["event_id"] not in always_ids:
            by_name.setdefault(e["event_name"], []).append(e)
    for group in by_name.values():
        rng.shuffle(group)
    names = sorted(by_name)
    rng.shuffle(names)
    while len(chosen) < size and any(by_name.values()):
        for name in names:
            if by_name[name] and len(chosen) < size:
                chosen.append(dict(by_name[name].pop(), selected="Random sample"))
    chosen.sort(key=lambda e: (e["event_time"], e["event_id"]))
    population = {}
    for e in events:
        population[e["event_name"]] = population.get(e["event_name"], 0) + 1
    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "account_id": snapshot.get("account_id"),
        "snapshot_collected_at": snapshot.get("collected_at"),
        "window_start": changes.get("start"),
        "window_end": changes.get("end"),
        "population": len(events),
        "population_by_event": dict(sorted(population.items())),
        "size": size,
        "seed": str(seed),
        "events": chosen,
    }, warnings


def sample_markdown(sample):
    lines = [
        f"# Change sample for account {sample['account_id']}",
        "",
        f"Security-relevant changes recorded by CloudTrail between {str(sample['window_start'])[:10]} and "
        f"{str(sample['window_end'])[:10]}: {sample['population']} in all, of which {len(sample['events'])} "
        "are sampled below. For each one, please provide the change record that authorized it (the ticket or "
        "request, who approved it and when, and any testing), or say that none exists. Save each record under "
        "`evidence/management/` and give its file name in the last column.",
        "",
        "| # | Event ID | Time (UTC) | Change | Region | Made by | Resource(s) | Change record |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for n, e in enumerate(sample["events"], 1):
        resources = ", ".join(e.get("resources") or []) or "-"
        lines.append(f"| {n} | `{e['event_id']}` | {e['event_time'][:19].replace('T', ' ')} | {e['event_name']} "
                     f"({e['event_source'].split('.')[0]}) | {e['region']} | {e.get('principal') or '-'} | "
                     f"{resources} | |")
    return "\n".join(lines) + "\n"


def _cmd_sample(args):
    with open(args.snapshot) as f:
        snapshot = json.load(f)
    try:
        sample, warnings = draw_sample(snapshot, args.size, args.seed)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w") as f:
        json.dump(sample, f, indent=2)
        f.write("\n")
    md = os.path.splitext(args.output)[0] + ".md"
    with open(md, "w") as f:
        f.write(sample_markdown(sample))
    print(f"Sampled {len(sample['events'])} of {sample['population']} change(s). Wrote {args.output} "
          f"(cite it with its sha256 {_sha256(args.output)} in {FILENAME}) and {md} (send to the client).")
    for w in warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    return 0


def _cmd_check(args):
    as_of = None
    support = None
    if args.snapshot:
        with open(args.snapshot) as f:
            snap = json.load(f)
        as_of = _parse_date(str(snap.get("collected_at", ""))[:10])
        support = snap.get("support")
    if args.as_of:
        as_of = _parse_date(args.as_of)
    if as_of is None:
        print("ERROR: give --snapshot or --as-of YYYY-MM-DD: items are judged as of the collection date.",
              file=sys.stderr)
        return 1
    categories, warnings = parse_categories(args.categories)
    rows, sample_rows, w = evaluate(args.evidence, args.framework, categories, as_of, support)
    for r in rows:
        print(f"{r['id']:<6} {r['status']:<15} {r['title']}" + (f" — {r['detail']}" if r["detail"] else ""))
    for s in sample_rows:
        print(f"       {s['status']:<15} {s['event']['event_id']} {s['event']['event_name']}")
    for x in warnings + w:
        print(f"WARNING: {x}", file=sys.stderr)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Management evidence for the aws-audit skill.")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("sample", help="draw the ME-6 change sample from a snapshot")
    p.add_argument("snapshot")
    p.add_argument("-o", "--output", required=True, help="sample .json to write (a .md is written beside it)")
    p.add_argument("--size", type=int, default=DEFAULT_SAMPLE_SIZE)
    p.add_argument("--seed", help="random seed (default: account and collection time, so it's repeatable)")
    p = sub.add_parser("check", help="print each item's status")
    p.add_argument("evidence", help=f"path to {FILENAME}")
    p.add_argument("--snapshot", help="snapshot whose collection date the items are judged at")
    p.add_argument("--as-of", help="judge at this date instead (YYYY-MM-DD)")
    p.add_argument("--framework", choices=FRAMEWORKS + ("all",), default="soc2")
    p.add_argument("--categories", default="Security",
                   help="Trust Services Categories, comma-separated (SOC 2; default Security)")
    args = parser.parse_args(argv)
    return _cmd_sample(args) if args.command == "sample" else _cmd_check(args)


if __name__ == "__main__":
    sys.exit(main())

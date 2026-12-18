#!/usr/bin/env python3
"""Plan or run a create-only, synthetic agentic detection test."""

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dashboards.agentic import compiled_rules, load_agentic_dashboard
from generate_agentic_attack_logs import QUERIES, OUTPUT, REPORT_SEED, cases, ndjson_batches

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_UPLOAD_RECORDS = 2_000


def upload_batches(samples, max_bytes):
    from agentic_live_resources import HarnessStop

    batches = {source: body.encode("utf-8") for source, body in ndjson_batches(samples).items()}
    records = sum(body.count(b"\n") for body in batches.values())
    if records > MAX_UPLOAD_RECORDS:
        raise HarnessStop(f"Synthetic records exceed the {MAX_UPLOAD_RECORDS:,}-record cap.")
    if sum(map(len, batches.values())) > min(max_bytes, MAX_UPLOAD_BYTES):
        raise HarnessStop("Synthetic upload exceeds the bytes cap.")
    if not records or records != 2 * len(samples):
        raise HarnessStop("The synthetic upload does not contain one pair per fixture.")
    return batches, records


def resolve_target(args):
    import oci
    from agentic_live_resources import HarnessStop, NO_RETRY, pages
    from oci_config import PROD_WRITE_OVERRIDE_ENV, ProdWriteGuardError, assert_write_allowed

    config = oci.config.from_file(profile_name=args.profile)
    config["log_requests"] = False
    tenancy = config["tenancy"]
    client_options = {"timeout": (5, 20), "retry_strategy": NO_RETRY}
    identity = oci.identity.IdentityClient(config, **client_options)
    compartments = [row for row in pages(
        identity.list_compartments, tenancy, compartment_id_in_subtree=True,
        access_level="ACCESSIBLE", lifecycle_state="ACTIVE", name=args.compartment_name,
    ) if row.name == args.compartment_name and row.lifecycle_state == "ACTIVE"]
    if len(compartments) > 1:
        raise HarnessStop("The exact compartment name is ambiguous.")
    if not compartments or not compartments[0].id or compartments[0].id == tenancy:
        raise HarnessStop("The exact name did not resolve an active non-root compartment.")
    compartment = compartments[0].id

    guard_env = {name: value for name, value in os.environ.items() if name != PROD_WRITE_OVERRIDE_ENV}
    try:
        assert_write_allowed(compartment, profile=args.profile, env=guard_env)
    except ProdWriteGuardError:
        raise HarnessStop("The repository production write guard rejected this target.") from None

    la = oci.log_analytics.LogAnalyticsClient(config, **client_options)
    namespaces = la.list_namespaces(tenancy, retry_strategy=NO_RETRY).data.items
    enabled = [row.namespace_name for row in namespaces if row.is_onboarded and row.namespace_name]
    if len(enabled) != 1:
        raise HarnessStop("The selected profile did not resolve one enabled Log Analytics namespace.")
    md = oci.management_dashboard.DashxApisClient(config, **client_options)
    return la, md, compartment, enabled[0]


def run_live(args, report):
    from agentic_live_resources import (
        HarnessStop, PROVIDER_ERRORS, clone_sources, dashboard, dashboard_searches, log_group,
        oversized, provider_message, query_hits, rewrite_query, upload, wait_for_upload,
    )

    run = uuid.uuid4().hex
    marker = f"agentic-{run}"
    stamp = datetime.now(timezone.utc) - timedelta(seconds=5)
    start, end = stamp - timedelta(minutes=2), stamp + timedelta(seconds=5)
    report["stage"] = "validate synthetic upload and compiled queries"
    samples = cases(REPORT_SEED, timestamp=stamp, run=run)
    batches, records = upload_batches(samples, args.max_upload_bytes)
    rules = [rule for _, rule in compiled_rules(QUERIES)]
    controls = {(case.id, case.source): case for case in samples}
    bound_sources = {source for rule in rules for source in rule["logsource"]["candidates"]}
    if set(batches) != bound_sources:
        raise HarnessStop("Synthetic batches and compiled rules bind to different sources.")
    for rule in rules:
        rewrite_query(rule["query"], {}, expected_sources=rule["logsource"]["candidates"])
    dashboard_searches(QUERIES, {})

    report["stage"] = "resolve approved target"
    la, md, compartment, namespace = resolve_target(args)
    inventory = report["resources"]
    report["stage"] = "create or reuse clone fields, parsers and log sources"
    sources, aliases = clone_sources(la, namespace, compartment, batches, inventory, provision=args.provision_clones)
    searches = dashboard_searches(QUERIES, aliases)
    report["stage"] = "create or reuse log group"
    group = log_group(la, namespace, compartment, inventory)

    def query(text, **kwargs):
        return query_hits(la, namespace, compartment, text, marker, start, end, **kwargs)

    report["stage"] = "upload and wait for synthetic records"
    uploads = upload(la, namespace, group.id, sources, batches, run, inventory)
    from dashboards.validation import query_deadline

    try:
        with query_deadline(args.timeout):
            wait_for_upload(
                la, namespace, uploads, lambda: query(None, max_count=records + 1) == records, args.timeout,
            )
    except TimeoutError:
        raise HarnessStop("Timed out waiting for uploaded marker records to become searchable.") from None

    report["stage"] = "query synthetic positive and near-miss controls"
    for rule in rules:
        candidates = rule["logsource"]["candidates"]
        text = rewrite_query(rule["query"], aliases, expected_sources=candidates)
        for source in candidates:
            row = {
                "id": rule["sigma_id"], "title": rule["title"], "source": source,
                "expected_positive": 1, "observed_positive": None, "near_miss_hits": None, "result": "ERROR",
            }
            report["rules"].append(row)
            control = controls.get((rule["sigma_id"], source))
            if control is None:
                row["error"] = "No synthetic positive and near-miss pair for this rule and source."
                continue
            errors = []
            for key, event in (("observed_positive", control.positive), ("near_miss_hits", control.negative)):
                try:
                    row[key] = query(text, source=source, case_marker=event["agentic_case"])
                except PROVIDER_ERRORS as exc:
                    errors.append(provider_message(exc))
                except HarnessStop as exc:
                    errors.append(str(exc))
            if errors:
                row["error"] = " ".join(dict.fromkeys(errors))
            else:
                row["result"] = "HIT" if (row["observed_positive"], row["near_miss_hits"]) == (1, 0) else "MISS"

    report["stage"] = "query dashboard saved searches"
    skip = {}
    for widget, info in (entry for entries in searches.values() for entry in entries):
        outcome = {"title": widget["title"], "query_bytes": len(info["query"].encode("utf-8")), "result": "ACCEPTED"}
        report["dashboard_queries"].append(outcome)
        try:
            query(info["query"], check_only=True)
        except PROVIDER_ERRORS as exc:
            outcome.update(result="REJECTED", error=provider_message(exc))
            if oversized(exc):
                skip[widget["title"]] = outcome["error"]

    report["stage"] = "create or reuse dashboard and saved searches"
    try:
        for name, entries in searches.items():
            dashboard(md, compartment, entries, skip, inventory, name=name)
    finally:
        for outcome in report["dashboard_queries"]:
            if outcome["title"] in skip:
                outcome["saved_search"] = "SKIPPED"
                outcome["skip_reason"] = skip[outcome["title"]]
    report["stage"] = "complete"
    return int(bool(skip) or any(row["result"] != "HIT" for row in report["rules"])
               or any(row["result"] != "ACCEPTED" for row in report["dashboard_queries"]))


def write_report(output, report):
    output.mkdir(parents=True, exist_ok=True)
    (output / "live-results.json").write_text(json.dumps(report, indent=2) + "\n")

    def table(headers, rows, keys):
        def cell(value):
            return "" if value is None else str(value).replace("|", r"\|").replace("\n", " ")

        return [
            "| " + " | ".join(headers) + " |",
            "| " + " | ".join("---" for _ in headers) + " |",
            *("| " + " | ".join(cell(row.get(key)) for key in keys) + " |" for row in rows),
        ]

    lines = ["# Agentic detection test", "", f"Stage: {report['stage']}", ""]
    if report.get("error"):
        lines.extend([report["error"], ""])
    lines.extend(table(
        ("Rule ID", "Rule", "Source", "Expected positive", "Observed positive", "Near-miss hits", "Result", "Error"),
        report["rules"],
        ("id", "title", "source", "expected_positive", "observed_positive", "near_miss_hits", "result", "error"),
    ))
    lines.extend(["", "## Dashboard query acceptance", ""])
    lines.extend(table(
        ("Saved search", "Query bytes", "Result", "Error", "Saved search disposition", "Skip reason"),
        report["dashboard_queries"], ("title", "query_bytes", "result", "error", "saved_search", "skip_reason"),
    ))
    (output / "live-results.md").write_text("\n".join(lines) + "\n")
    resources = ["# Agentic detection test resources", ""]
    resources.extend(table(("Type", "Display name", "Disposition"), report["resources"], ("type", "display_name", "status")))
    (output / "live-resources.md").write_text("\n".join(resources) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Print an offline plan (default).")
    mode.add_argument("--live", action="store_true", help="Enable OCI reads and create-only operations.")
    parser.add_argument("--provision-clones", action="store_true", help="Create missing clone definitions in live mode.")
    parser.add_argument("--profile", help="Named OCI SDK profile required in live mode.")
    parser.add_argument("--compartment-name", help="Exact name of the test compartment required in live mode.")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--seed", type=int, default=REPORT_SEED)
    parser.add_argument("--timeout", type=int, default=300, help="Upload visibility timeout in seconds.")
    parser.add_argument("--max-upload-bytes", type=int, default=MAX_UPLOAD_BYTES, help="Limit total NDJSON upload bytes.")
    args = parser.parse_args(argv)
    if args.provision_clones and not args.live:
        parser.error("--provision-clones requires --live")
    if args.live and (not args.profile or args.profile.strip().upper() in {"", "DEFAULT"}):
        parser.error("--live requires an explicit named --profile; DEFAULT is refused")
    if args.live and (not args.compartment_name or not args.compartment_name.strip()):
        parser.error("--live requires an exact --compartment-name")
    if args.live and args.seed != REPORT_SEED:
        parser.error("--live requires synthetic fixture seed 17")
    if not 1 <= args.timeout <= 1800:
        parser.error("--timeout must be between 1 and 1800 seconds")
    if not 1 <= args.max_upload_bytes <= MAX_UPLOAD_BYTES:
        parser.error("--max-upload-bytes must be between 1 and 5242880")
    if not args.live:
        examples = cases(args.seed)
        rules = sum(1 for _ in compiled_rules(QUERIES))
        dashboards = load_agentic_dashboard(QUERIES)
        searches = sum(len(config["widgets"]) for config in dashboards.values())
        print("Dry run for agentic-detection-test and the agentic dashboards")
        print(f"Check reusable clone fields and parser contracts for {len(ndjson_batches(examples))} sources.")
        print(f"Create or reuse one log group, {searches} saved searches and {len(dashboards)} dashboards.")
        print(f"Upload {2 * len(examples)} synthetic records and evaluate {rules} rules.")
        return 0
    from agentic_live_resources import HarnessStop, PROVIDER_ERRORS, provider_message

    report = {"stage": "validate synthetic upload and compiled queries", "rules": [], "dashboard_queries": [],
              "resources": []}
    try:
        result = run_live(args, report)
    except HarnessStop as exc:
        report["error"] = str(exc)
        result = 1
    except PROVIDER_ERRORS as exc:
        report["error"] = provider_message(exc)
        result = 1
    except KeyboardInterrupt:
        report["error"] = "The operator interrupted the live test."
        result = 130
    except Exception:
        report["error"] = "Live test stopped at the reported stage. Provider diagnostics were withheld."
        result = 1
    try:
        write_report(args.output, report)
    except OSError:
        print("Could not write the agentic live test reports.", file=sys.stderr)
        return 1
    print("Agentic live test report written." if not result else "Agentic live test reported a failure.")
    return result


if __name__ == "__main__":
    raise SystemExit(main())

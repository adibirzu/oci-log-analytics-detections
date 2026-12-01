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
from dashboards.agentic import NAME, QUERY_DIR, compiled_rules
from generate_agentic_attack_logs import QUERIES, OUTPUT, cases, matches, ndjson_batches


def run_live(args, report):
    import oci

    from agentic_live_resources import (
        HarnessStop, check_sources, dashboard, log_group, query_hits, source_requirements, upload, wait_for_upload,
    )

    os.environ["OCI_PROFILE"] = args.profile
    if args.compartment:
        os.environ["OCI_COMPARTMENT_ID"] = args.compartment
    import oci_config

    if oci_config.OCI_PROFILE != args.profile:
        raise HarnessStop("The selected profile differs from the active repository profile.")
    config = oci_config.get_oci_config()
    config["log_requests"] = False
    compartment = args.compartment or oci_config.resolve_compartment_id()
    if not compartment or compartment == config["tenancy"]:
        raise HarnessStop("Set an explicit test compartment outside the tenancy root.")
    try:
        oci_config.assert_write_allowed(compartment, profile=args.profile, override=args.i_understand_prod)
    except oci_config.ProdWriteGuardError:
        raise HarnessStop("The repository production write guard rejected this target.") from None

    la = oci.log_analytics.LogAnalyticsClient(config, timeout=(5, 20))
    md = oci.management_dashboard.DashxApisClient(config, timeout=(5, 20))
    namespaces = la.list_namespaces(compartment_id=config["tenancy"]).data.items
    if len(namespaces) != 1:
        raise HarnessStop("The selected profile did not resolve one enabled Log Analytics namespace.")
    namespace = namespaces[0].namespace_name

    run = uuid.uuid4().hex[:12]
    stamp = datetime.now(timezone.utc) - timedelta(seconds=5)
    samples = cases(args.seed, timestamp=stamp, run=run)
    rules = list(compiled_rules(QUERIES))
    batches = ndjson_batches(samples)
    inventory = report["resources"]
    report["stage"] = "validate existing fields, parsers and log sources"
    sources = check_sources(la, namespace, compartment, set(batches), source_requirements(rules, samples), inventory)
    report["stage"] = "create or reuse log group"
    group = log_group(la, namespace, compartment, inventory)

    start, end = stamp - timedelta(minutes=2), stamp + timedelta(minutes=2)
    marker = f"agentic-{run}"
    report["stage"] = "upload and wait for synthetic records"
    uploads = upload(la, namespace, group.id, sources, batches, run, inventory)
    from dashboards.validation import query_deadline

    try:
        with query_deadline(args.timeout):
            wait_for_upload(
                la, namespace, uploads,
                lambda: query_hits(
                    la, namespace, compartment, None, marker, start, end, max_count=2 * len(samples) + 1,
                ) == 2 * len(samples),
                args.timeout,
            )
    except TimeoutError:
        raise HarnessStop("Timed out waiting for uploaded marker records to become searchable.") from None

    report["stage"] = "query synthetic positive and negative controls"
    for _, rule in rules:
        for source in rule["logsource"]["candidates"]:
            positive = [case.positive for case in samples if case.source == source]
            negative = [case.negative for case in samples if case.source == source]
            query = rule["query"]
            row = {
                "id": rule["sigma_id"], "title": rule["title"], "source": source,
                "expected": sum(matches(query, source, item) for item in positive),
                "negative_expected": sum(matches(query, source, item) for item in negative),
                "hits": None, "negative_hits": None, "result": "query_error",
            }
            report["rules"].append(row)
            try:
                row["hits"] = query_hits(la, namespace, compartment, query, marker, start, end, "positive", source)
                row["negative_hits"] = query_hits(la, namespace, compartment, query, marker, start, end, "negative", source)
            except oci.exceptions.ServiceError as exc:
                if exc.status in {401, 403}:
                    raise HarnessStop("The provider denied detection-query access for the selected target.") from None
                continue
            except oci.exceptions.RequestException:
                continue
            row["result"] = (
                "mismatch" if (row["hits"], row["negative_hits"]) != (row["expected"], row["negative_expected"])
                else "hit" if row["expected"] else "no_positive_control"
            )
    report["stage"] = "create or reuse dashboard and saved searches"
    dashboard(md, compartment, inventory)
    report["stage"] = "complete"
    return int(any(row["result"] in {"mismatch", "query_error"} for row in report["rules"]))


def write_report(output, report):
    output.mkdir(parents=True, exist_ok=True)
    (output / "agentic-live-test.json").write_text(json.dumps(report, indent=2) + "\n")

    def cell(value):
        return "" if value is None else str(value).replace("|", r"\|").replace("\n", " ")

    lines = ["# Agentic detection test", "", f"Stage: {report['stage']}", ""]
    if report.get("error"):
        lines.extend([report["error"], ""])
    lines.extend(["| ID | Rule | Source | Expected | Hits | Negative expected | Negative hits | Result |",
                  "| --- | --- | --- | ---: | ---: | ---: | ---: | --- |"])
    for row in report["rules"]:
        keys = ("id", "title", "source", "expected", "hits", "negative_expected", "negative_hits", "result")
        lines.append("| " + " | ".join(cell(row[key]) for key in keys) + " |")
    lines.extend(["", "| Type | Display name | Status |", "| --- | --- | --- |"])
    for row in report["resources"]:
        lines.append("| " + " | ".join(cell(row[key]) for key in ("type", "display_name", "status")) + " |")
    (output / "agentic-live-test.md").write_text("\n".join(lines) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Print an offline plan (default).")
    mode.add_argument("--live", action="store_true", help="Enable OCI reads and create-only operations.")
    parser.add_argument("--profile", help="Named OCI SDK profile required in live mode.")
    parser.add_argument("--compartment", help="Explicit test compartment identifier.")
    parser.add_argument("--i-understand-prod", action="store_true", help="Pass the repository production guard override.")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--timeout", type=int, default=300, help="Upload visibility timeout in seconds.")
    args = parser.parse_args(argv)
    if args.live and (not args.profile or args.profile.strip().upper() in {"", "DEFAULT"}):
        parser.error("--live requires an explicit named --profile; DEFAULT is refused")
    if not 1 <= args.timeout <= 1800:
        parser.error("--timeout must be between 1 and 1800 seconds")
    if not args.live:
        examples = cases(args.seed)
        rules = sum(1 for _ in compiled_rules(QUERIES))
        searches = len(list((QUERIES / QUERY_DIR).glob("*.json")))
        print(f"Dry run for agentic-detection-test and {NAME}")
        print(f"Check reusable source and parser contracts for {len(ndjson_batches(examples))} sources.")
        print(f"Create or reuse one log group, {searches} saved searches and one dashboard.")
        print(f"Upload {2 * len(examples)} synthetic records and evaluate {rules} rules.")
        return 0
    from agentic_live_resources import HarnessStop

    report = {"stage": "resolve approved target", "rules": [], "resources": []}
    try:
        result = run_live(args, report)
    except HarnessStop as exc:
        report["error"] = str(exc)
        result = 1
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

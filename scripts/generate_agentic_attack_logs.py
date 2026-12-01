#!/usr/bin/env python3
"""Generate seeded inert NDJSON and evaluate the compiled detection queries offline."""

import argparse
import json
import random
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentic_ocl import evaluate, parse
from agentic_sigma_fixtures import condition_tree, controls, sigma_matches
from convert_sigma import load_config
from dashboards.agentic import compiled_rules
from logsources.agentic_sources import source_registry
from sigma_converter.agentic import ENDPOINT, WINDOWS_EVENTS, agentic_fields

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "scripts/fixtures/agentic_attack_cases.json"
QUERIES = ROOT / "queries"
OUTPUT = ROOT / "test_data/agentic"
REPORT = ROOT / "docs/AGENTIC_OFFLINE_TEST_RESULTS.md"
REPORT_SEED = 17
START = datetime(2026, 2, 15, 14, 30, tzinfo=timezone.utc)
SOURCES = source_registry()


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    source: str
    category: str
    query: str
    positive: dict
    negative: dict


def raw_line(event):
    return json.dumps(event, sort_keys=True)


def path_keys(path):
    if not path.startswith("$.") or any(char in path for char in "[]*"):
        raise ValueError(f"Unsupported JSON parser path {path}")
    return path[2:].split(".")


def parser_fields(source, raw):
    record = json.loads(raw)
    if not isinstance(record, dict):
        raise ValueError("A JSON parser record must be an object")
    fields = {"Log Source": source}
    for display, path, _ in SOURCES[source].fields:
        value = record
        for key in path_keys(path):
            value = value.get(key) if isinstance(value, dict) else None
        if value is not None:
            fields[display] = value
    return fields


def matches(query, source, event):
    return evaluate(parse(query), parser_fields(source, raw_line(event)))


def sigma_rules():
    directory = ROOT / "rules/agentic"
    result = {}
    for path in sorted((*directory.rglob("*.yaml"), *directory.rglob("*.yml"))):
        rule = yaml.safe_load(path.read_text())
        if rule["id"] in result:
            raise ValueError(f"Duplicate Sigma ID in {path.relative_to(ROOT)}")
        result[rule["id"]] = (path.relative_to(ROOT).as_posix(), rule)
    return result


def fixture_rows(section):
    rows = {}
    for row in json.loads(FIXTURES.read_text())[section]:
        key = (row["sigma_id"], row["source"])
        if key in rows or not row["reason"].strip():
            raise ValueError("Fixture entry needs a unique binding and a reason")
        rows[key] = row
    return rows


def fixture_exceptions():
    return {key: row["reason"] for key, row in fixture_rows("exceptions").items()}


def baseline(source, category, stamps, host, rng):
    context = {
        "time": stamps, "Host Name": host, "User": f"example-user-{rng.randrange(1000):03d}",
        "Client IP": f"192.0.2.{rng.randrange(1, 255)}",
        "Source IP": f"192.0.2.{rng.randrange(1, 255)}",
        "Destination IP": f"198.51.100.{rng.randrange(1, 255)}",
    }
    if ENDPOINT.get(source) == "windows":
        context["Event ID"] = int(WINDOWS_EVENTS[category])
        context["Utc Time"] = stamps
    elif ENDPOINT.get(source) == "linux":
        context["Event Type"] = category
    return {path: context[field] for field, path, _ in SOURCES[source].fields if field in context}


def raw_event(values, marker):
    record = {"agentic_case": marker}
    for path, value in values.items():
        if value is None:
            continue
        *parents, field = path_keys(path)
        key = record
        for parent in parents:
            key = key.setdefault(parent, {})
        key[field] = value
    return record


def cases(seed=REPORT_SEED, *, timestamp=START, run="offline"):
    rng = random.Random(seed)
    stamps = timestamp.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    sigma = sigma_rules()
    aliases = agentic_fields(load_config()[0])
    overrides = fixture_rows("overrides")
    exceptions = fixture_exceptions()
    bindings = set()
    samples = []
    for _, query in compiled_rules(QUERIES):
        sigma_id = query["sigma_id"]
        rule = sigma[sigma_id][1]
        category = rule["logsource"].get("category") or rule["logsource"]["service"]
        for source in query["logsource"]["candidates"]:
            key = (sigma_id, source)
            bindings.add(key)
            if key in exceptions:
                continue
            fields = {field: path for field, path, _ in SOURCES[source].fields}
            paths = {alias: fields[display.strip("'")] for alias, display in aliases.items()
                     if display.strip("'") in fields}
            tree = condition_tree(rule["detection"], paths)
            number = len(bindings)
            host = f"agentic-{run}-{number:03d}.example.org"
            base = baseline(source, category, stamps, host, rng)
            if key in overrides:
                row = overrides[key]
                pair = tuple(base | {paths[field]: value for field, value in row[control].items()}
                             for control in ("positive", "negative"))
                if not sigma_matches(tree, pair[0]) or sigma_matches(tree, pair[1]):
                    raise ValueError(f"Override fails the source Sigma condition for {sigma_id}")
            else:
                pair = controls(tree, base)
            if pair is None:
                continue
            marker = f"agentic-{run}-{number:03d}"
            samples.append(Case(
                sigma_id, rule["title"], source, category, query["query"],
                raw_event(pair[0], marker + "-positive"), raw_event(pair[1], marker + "-negative"),
            ))
    if (overrides.keys() | exceptions.keys()) - bindings or overrides.keys() & exceptions.keys():
        raise ValueError("Fixture entries must reference a single current rule/source binding")
    return samples


def ndjson_batches(samples):
    records = defaultdict(list)
    for case in samples:
        records[case.source].extend((case.positive, case.negative))
    return {source: "".join(raw_line(event) + "\n" for event in events)
            for source, events in sorted(records.items())}


def offline_results(samples, *, seed=REPORT_SEED):
    sigma = sigma_rules()
    rules = list(compiled_rules(QUERIES))
    exceptions = fixture_exceptions()
    overrides = fixture_rows("overrides")
    own = {}
    categories = defaultdict(list)
    for case in samples:
        positive = parser_fields(case.source, raw_line(case.positive))
        negative = parser_fields(case.source, raw_line(case.negative))
        own[case.id, case.source] = (positive, negative)
        categories[case.category].append((case, positive))

    counts = Counter({"rules": len(rules), "sources": len(SOURCES), "bindings": 0, "HIT": 0, "MISS": 0,
                      "NO-FIXTURE": 0, "near_miss_hits": 0, "cross_hits": 0, "unlisted_exceptions": 0,
                      "manual_controls": len(overrides)})
    rows, cross_hits = [], []
    for name, rule in rules:
        sigma_id = rule["sigma_id"]
        category = rule["agentic"]["category"]
        rule_file = sigma[sigma_id][0]
        query_file = f"queries/agentic/{name}.json"
        tree = parse(rule["query"])
        for source in rule["logsource"]["candidates"]:
            row = {
                "sigma_id": sigma_id, "rule_file": rule_file, "query_file": query_file,
                "source": source, "category": category, "expected_positive": 1,
                "observed_positive": None, "near_miss_hits": None, "status": "NO-FIXTURE", "reason": "",
            }
            key = (sigma_id, source)
            if key in own:
                if key in overrides:
                    row["fixture_reason"] = overrides[key]["reason"]
                row["observed_positive"], row["near_miss_hits"] = (
                    int(evaluate(tree, control)) for control in own[key]
                )
                counts["near_miss_hits"] += row["near_miss_hits"]
                row["status"] = "HIT"
                if row["observed_positive"] != 1 or row["near_miss_hits"]:
                    row["status"] = "MISS"
                    row["reason"] = "Compiled query did not separate the Sigma controls"
            else:
                row["reason"] = exceptions.get(key, "No one-field Sigma control pair was derived")
                counts["unlisted_exceptions"] += int(key not in exceptions)
            counts["bindings"] += 1
            counts[row["status"]] += 1
            rows.append(row)
        for case, positive in categories[category]:
            if case.id != sigma_id and evaluate(tree, positive):
                cross_hits.append({
                    "sigma_id": sigma_id, "rule_file": rule_file, "fixture_sigma_id": case.id,
                    "fixture_rule_file": sigma[case.id][0], "source": case.source, "category": category,
                })
    counts["cross_hits"] = len(cross_hits)
    parsers = [{"source": spec.display, "parser": spec.parser_display, "format": "JSON / scalar JSONPath"}
               for spec in SOURCES.values()]
    return {"seed": seed, "counts": dict(counts), "parsers": parsers, "bindings": rows, "cross_hits": cross_hits}


def render_report(report):
    counts = report["counts"]
    lines = [
        "# Agentic offline detection results", "",
        f"Seed `{report['seed']}` produced {counts['HIT']} HIT, {counts['MISS']} MISS and "
        f"{counts['NO-FIXTURE']} NO-FIXTURE across {counts['bindings']} bindings "
        f"for {counts['rules']} imported rules and {counts['sources']} sources.",
        f"The near-miss controls produced {counts['near_miss_hits']} hits. "
        f"Positive controls produced {counts['cross_hits']} cross-hits.", "",
        "The source Sigma condition defines the controls. Each raw NDJSON record is parsed through its source's "
        "configured JSON paths before the local SEARCH evaluator applies the compiled OCL.",
        f"The controls include {counts['manual_controls']} documented overrides. A near-miss changes one "
        "parser input field along with the fixture marker.",
        "The endpoint sources expect Sysmon JSON and normalized Linux syslog JSON. "
        "The table reports local parser and SEARCH results. OCI ingestion and query behavior remain unverified.", "",
        "Regenerate with `python3 scripts/generate_agentic_attack_logs.py`. "
        "Use `--check` to verify report freshness.", "",
        "## Local parser coverage", "",
        "| Source | Parser | Local format |", "| --- | --- | --- |",
    ]
    for row in report["parsers"]:
        lines.append(f"| {row['source']} | {row['parser']} | {row['format']} |")
    lines.extend(["", "## Rule/source controls", "",
                  "| Sigma rule file | Source | Expected positive | Observed positive | Near-miss hits | Status | Reason |",
                  "| --- | --- | ---: | ---: | ---: | --- | --- |"])
    for row in report["bindings"]:
        lines.append("| " + " | ".join(
            f"`{row[field]}`" if field == "rule_file" else str(row[field] if row[field] is not None else "—")
            for field in ("rule_file", "source", "expected_positive", "observed_positive",
                          "near_miss_hits", "status")
        ) + " | " + (row["reason"] or row.get("fixture_reason", "")).replace("|", r"\|") + " |")
    lines.extend(["", "## Cross-hits", "",
                  "Each row records a positive fixture that also matched another rule in its category.", "",
                  "| Matching rule | Positive fixture rule | Source | Category |", "| --- | --- | --- | --- |"])
    for row in report["cross_hits"]:
        lines.append(f"| `{row['rule_file']}` | `{row['fixture_rule_file']}` | {row['source']} | {row['category']} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=REPORT_SEED)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--check", action="store_true", help="Check the tracked report against its canonical seed.")
    args = parser.parse_args(argv)
    samples = cases(args.seed)
    report = offline_results(samples, seed=args.seed)
    args.output.mkdir(parents=True, exist_ok=True)
    for source, body in ndjson_batches(samples).items():
        name = "agentic-" + source.lower().replace(" ", "-") + ".ndjson"
        (args.output / name).write_text(body)
    (args.output / "offline-results.json").write_text(json.dumps(report, indent=2) + "\n")

    counts = report["counts"]
    print(f"{counts['HIT']} HIT, {counts['MISS']} MISS, {counts['NO-FIXTURE']} NO-FIXTURE, "
          f"{counts['near_miss_hits']} near-miss hits, {counts['cross_hits']} cross-hits")
    if args.check:
        if args.seed != REPORT_SEED:
            parser.error("--check requires the canonical report seed")
        if not REPORT.is_file() or REPORT.read_text() != render_report(report):
            print("Agentic offline report is stale", file=sys.stderr)
            return 1
    elif args.seed == REPORT_SEED:
        REPORT.write_text(render_report(report))
    return int(bool(counts["MISS"] or counts["unlisted_exceptions"]))


if __name__ == "__main__":
    sys.exit(main())

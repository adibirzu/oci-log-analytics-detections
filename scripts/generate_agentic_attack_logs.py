#!/usr/bin/env python3
"""Emit seeded, parser-shaped agentic detection fixtures as inert NDJSON."""

import argparse
import json
import random
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentic_ocl import evaluate, parse
from dashboards.agentic import compiled_rules
from logsources.agentic_sources import source_registry
from sigma_converter.agentic import ENDPOINT, WINDOWS_EVENTS

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "scripts/fixtures/agentic_attack_cases.json"
QUERIES = ROOT / "queries"
OUTPUT = ROOT / "test_data/agentic"
START = datetime(2026, 2, 15, 14, 30, tzinfo=timezone.utc)


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    source: str
    category: str
    query: str
    positive: dict
    negative: dict


def parser_fields(source, event):
    fields = {"Log Source": source}
    for display, path, _ in source_registry()[source].fields:
        value = event
        for key in path[2:].split("."):
            value = value.get(key) if isinstance(value, dict) else None
        if value is not None:
            fields[display] = value
    return fields


def matches(query, source, event):
    return evaluate(parse(query), parser_fields(source, event))


def cases(seed=17, *, timestamp=START, run="offline"):
    rng = random.Random(seed)
    stamps = timestamp.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    definitions = source_registry()
    compiled = dict(compiled_rules(QUERIES))
    samples = []
    for index, row in enumerate(json.loads(FIXTURES.read_text())):
        rule = compiled[row["rule"]]
        source = row["source"]
        category = rule["agentic"]["category"]
        if source not in rule["logsource"]["candidates"]:
            raise ValueError("Fixture source does not match the compiled query")
        host = f"agentic-{run}-{index + 1:02d}.example.org"
        base = {}
        for field, path, _ in definitions[source].fields:
            if "." in path[2:]:
                continue
            if field == "time":
                base[path[2:]] = stamps
            elif field == "Host Name":
                base[path[2:]] = host
            elif field == "User":
                base[path[2:]] = f"example-user-{rng.randrange(1000):03d}"
            elif field in {"Client IP", "Source IP", "Destination IP"}:
                base[path[2:]] = f"192.0.2.{rng.randrange(1, 255)}"
        if ENDPOINT.get(source) == "windows":
            base["EventID"] = int(WINDOWS_EVENTS[category])
        if ENDPOINT.get(source) == "linux":
            base["EventType"] = category
        positive = {**base, **row["positive"], "agentic_case": f"agentic-{run}-{index:02d}-positive"}
        negative = {**base, **row["negative"], "agentic_case": f"agentic-{run}-{index:02d}-negative"}
        sample = Case(rule["sigma_id"], rule["title"], source, category, rule["query"], positive, negative)
        if not matches(sample.query, source, positive) or matches(sample.query, source, negative):
            raise ValueError(f"Fixture expectation failed for {row['rule']}")
        samples.append(sample)
    return samples


def ndjson_batches(samples):
    records = defaultdict(list)
    for case in samples:
        records[case.source].extend((case.positive, case.negative))
    return {source: "".join(json.dumps(event, sort_keys=True) + "\n" for event in events)
            for source, events in sorted(records.items())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=17)
    args = parser.parse_args()
    samples = cases(args.seed)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for source, body in ndjson_batches(samples).items():
        name = "agentic-" + source.lower().replace(" ", "-") + ".ndjson"
        (OUTPUT / name).write_text(body)
    print(f"Generated {len(samples)} positive and {len(samples)} negative events in {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

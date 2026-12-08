#!/usr/bin/env python3
"""Regenerate the agentic dashboard saved-search query files."""

import argparse
import json
from pathlib import Path

from dashboards.agentic import QUERY_DIR, dashboard_queries

QUERIES = Path(__file__).resolve().parents[1] / "queries"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    outputs = {QUERIES / path: json.dumps(row, indent=2) + "\n"
               for path, row in dashboard_queries(QUERIES).items()}
    stale = set((QUERIES / QUERY_DIR).glob("*.json")) - outputs.keys()
    if not outputs or (args.check and stale):
        parser.exit(1, "Missing compiled rules or unexpected stale dashboard searches.\n")
    for path, content in outputs.items():
        if args.check:
            if not path.is_file() or path.read_text() != content:
                parser.exit(1, f"Stale generated search {path.name}\n")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    for path in sorted(stale):
        path.unlink()
    print(f"{len(outputs)} agentic saved searches {'checked' if args.check else 'generated'}")


if __name__ == "__main__":
    main()

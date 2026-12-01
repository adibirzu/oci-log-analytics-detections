"""Build the agentic dashboard and its saved searches from compiled rules."""

import json
import re
from collections import defaultdict
from pathlib import Path

NAME = "agentic-Attack detections"
DESCRIPTION = "Agentic attack detections by framework, tactic, source, host and user."
QUERY_DIR = "agentic/dashboard"
OVERVIEW = {
    "framework": "Hits by framework",
    "tactic": "Hits by tactic",
    "source": "Hits by log source",
    "hosts": "Top hosts",
    "users": "Top users",
}


def compiled_rules(queries_dir):
    for path in sorted((Path(queries_dir) / "agentic").glob("*.json")):
        row = json.loads(path.read_text())
        if row.get("agentic"):
            yield path.stem, row


def joined(predicates):
    return " or ".join(f"({query})" for query in dict.fromkeys(predicates))


def metric_columns(scope, groups):
    """Count once per matching group, including events that match several groups."""
    assignments = []
    aggregates = []
    for group, predicates in sorted(groups.items()):
        alias = "hits_" + re.sub(r"[^a-z0-9]+", "_", group.lower())
        assignments.append(f"eval {alias} = if({joined(predicates)}, 1, 0)")
        aggregates.append(f"sum({alias}) as {alias}")
    return scope + " | " + " | ".join(assignments) + " | stats " + ", ".join(aggregates)


def dashboard_queries(queries_dir):
    rules = [row for _, row in compiled_rules(queries_dir)]
    if not rules:
        return {}
    categories = defaultdict(list)
    frameworks = defaultdict(list)
    tactics = defaultdict(list)
    sources = set()
    for row in rules:
        meta = row["agentic"]
        query = row["query"]
        categories[meta["category"]].append(query)
        frameworks[meta["framework"]].append(query)
        for tactic in row["mitre_attack"]["tactics"]:
            tactics[tactic].append(query)
        sources.update(row["logsource"]["candidates"])
    source_scope = joined(f"'Log Source' = '{source}'" for source in sorted(sources))
    matched_scope = joined(row["query"] for row in rules)
    result = {
        "framework": metric_columns(source_scope, frameworks),
        "tactic": metric_columns(source_scope, tactics),
        "source": matched_scope + " | stats count as Hits by 'Log Source' | sort -Hits",
        "hosts": matched_scope + " | where 'Host Name' != null | stats count as Hits by 'Host Name' | sort -Hits | head 20",
        "users": matched_scope + " | where User != null | stats count as Hits by User | sort -Hits | head 20",
    }
    result.update((category, joined(predicates)) for category, predicates in sorted(categories.items()))
    return {
        f"{QUERY_DIR}/{key}.json": {
            "title": f"agentic-{OVERVIEW.get(key, key.replace('_', ' '))}",
            "description": DESCRIPTION if key in OVERVIEW else f"Events matching agentic {key.replace('_', ' ')} detections.",
            "query": query,
            "level": "informational",
            "logsource": {"product": "agentic", "candidates": sorted(sources)},
        }
        for key, query in result.items()
    }


def load_agentic_dashboard(queries_dir):
    directory = Path(queries_dir) / QUERY_DIR
    files = sorted(directory.glob("*.json"), key=lambda p: (p.stem not in OVERVIEW, p.stem))
    if not files:
        return {}
    return {NAME: {
        "description": DESCRIPTION,
        "widgets": [
            {
                "title": json.loads(path.read_text())["title"],
                "query_file": path.relative_to(queries_dir).as_posix(),
                "width": 12 if path.stem in {"framework", "tactic"} else 6,
                "height": 4,
            }
            for path in files
        ],
    }}

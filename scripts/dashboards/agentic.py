"""Build the agentic dashboard and its saved searches from compiled rules."""

import json
import re
from collections import defaultdict
from itertools import groupby
from pathlib import Path

NAME = "agentic-Attack detections"
DESCRIPTION = "Agentic attack detections by framework, tactic, source, host and user."
QUERY_DIR = "agentic/dashboard"
# Use Forge's source-query ceiling as a conservative local budget. Reserve
# space for field/source prefixes and scope filters in the operator test.
MAX_SAVED_SEARCH_CHARS = 20_000
QUERY_SCOPE_RESERVE = 4_000
MAX_DASHBOARD_WIDGETS = 30
OVERVIEW = {
    "framework": "Hits by framework",
    "tactic": "Hits by tactic",
    "source": "Hits by log source",
    "hosts": "Top hosts",
    "users": "Top users",
}
TAXONOMY_DASHBOARD = "agentic-Attack detections by framework and tactic"
SOURCE_HOST_DASHBOARD = "agentic-Attack detections by source and host"
USER_DASHBOARD = "agentic-Attack detections by user"
OVERVIEW_DASHBOARDS = {
    "framework": TAXONOMY_DASHBOARD,
    "tactic": TAXONOMY_DASHBOARD,
    "source": SOURCE_HOST_DASHBOARD,
    "hosts": SOURCE_HOST_DASHBOARD,
    "users": USER_DASHBOARD,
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


def bounded_queries(items, render, title, *, suffix_chars=0):
    budget = MAX_SAVED_SEARCH_CHARS - QUERY_SCOPE_RESERVE - suffix_chars
    part = []
    query = ""
    for item in items:
        candidate = render([*part, item])
        if len(candidate) > budget:
            if part:
                yield query
            part = []
            candidate = render([item])
            if len(candidate) > budget:
                raise ValueError(f"{title} has a predicate that exceeds the saved-search character budget")
        part.append(item)
        query = candidate
    if part:
        yield query


def metric_queries(scope, groups, title):
    items = [(group, query) for group, predicates in sorted(groups.items()) for query in dict.fromkeys(predicates)]

    def render(part):
        grouped = {group: [query for _, query in rows] for group, rows in groupby(part, key=lambda row: row[0])}
        return metric_columns(scope, grouped)

    return bounded_queries(items, render, title)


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
    predicates = dict.fromkeys(row["query"] for row in rules)
    suffixes = {
        "source": " | stats count as Hits by 'Log Source' | sort -Hits",
        "hosts": " | where 'Host Name' != null | stats count as Hits by 'Host Name' | sort -Hits | head 20",
        "users": " | where User != null | stats count as Hits by User | sort -Hits | head 20",
    }
    scopes = list(bounded_queries(predicates, joined, "Agentic overview",
                                  suffix_chars=max(map(len, suffixes.values()))))
    parts = {
        "framework": metric_queries(source_scope, frameworks, OVERVIEW["framework"]),
        "tactic": metric_queries(source_scope, tactics, OVERVIEW["tactic"]),
        **{key: [scope + suffix for scope in scopes] for key, suffix in suffixes.items()},
    }
    parts.update((key, bounded_queries(dict.fromkeys(rows), joined, key)) for key, rows in sorted(categories.items()))
    result = {}
    for key, queries in parts.items():
        queries = list(queries)
        label = OVERVIEW.get(key, key.replace("_", " "))
        for index, query in enumerate(queries, 1):
            part = f" (part {index:02d} of {len(queries):02d})" if len(queries) > 1 else ""
            stem = f"{key}_part_{index:02d}" if part else key
            result[f"{QUERY_DIR}/{stem}.json"] = {
                "title": f"agentic-{label}{part}",
                "description": DESCRIPTION if key in OVERVIEW else f"Events matching agentic {label} detections.",
                "query": query,
                "level": "informational",
                "logsource": {"product": "agentic", "candidates": sorted(sources)},
            }
    return result


def load_agentic_dashboard(queries_dir):
    directory = Path(queries_dir) / QUERY_DIR
    groups = {name: [] for name in (NAME, *dict.fromkeys(OVERVIEW_DASHBOARDS.values()))}
    for path in sorted(directory.glob("*.json")):
        key = path.stem.split("_part_", 1)[0]
        name = OVERVIEW_DASHBOARDS.get(key, NAME)
        groups[name].append({
            "title": json.loads(path.read_text())["title"],
            "query_file": path.relative_to(queries_dir).as_posix(),
            "width": 12 if name == TAXONOMY_DASHBOARD else 6,
            "height": 4,
        })
    dashboards = {}
    for name, widgets in groups.items():
        for offset in range(0, len(widgets), MAX_DASHBOARD_WIDGETS):
            label = f"{name} (part {offset // MAX_DASHBOARD_WIDGETS + 1})" if offset else name
            dashboards[label] = {"description": DESCRIPTION, "widgets": widgets[offset:offset + MAX_DASHBOARD_WIDGETS]}
    return dashboards

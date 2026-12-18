"""Offline behavior contracts for agentic endpoint, HTTP and Sigma expansion."""

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from scripts import agentic_ocl
from scripts.convert_sigma import convert_rule, load_config
from scripts.generate_content_manifest import _query_surface

ROOT = Path(__file__).resolve().parents[1]


def compile_sample(tmp_path, source, selection, **metadata):
    path = tmp_path / "rule.yaml"
    path.write_text(yaml.safe_dump({
        "title": "Synthetic detection contract",
        "logsource": source,
        "detection": {"selection": selection, "condition": "selection"},
        **metadata,
    }))
    return convert_rule(path, *load_config(), agentic=True)


@pytest.mark.parametrize(("source", "field", "display", "sources"), [
    ({"category": "process_creation"}, "Image", "Process Name", ("Windows Sysmon", "Linux Syslog")),
    ({"category": "file_event"}, "TargetFilename", "Target Filename", ("Windows Sysmon", "Linux Syslog")),
    ({"category": "dns_query"}, "QueryName", "Query Name", ("Windows Sysmon", "Linux Syslog")),
    ({"product": "windows", "category": "registry_set"}, "TargetObject", "Target Object", ("Windows Sysmon",)),
    ({"category": "webserver"}, "cs-headers", "Request Headers", ("Web Application",)),
    ({"category": "proxy"}, "c-uri", "Request URL", ("Proxy",)),
])
def test_agentic_uses_field_backed_sources(tmp_path, source, field, display, sources):
    result = compile_sample(tmp_path, source, {field: "synthetic"})
    assert not result.get("logsource_fallback")
    assert display in result["query"]
    assert len(result["logsource"]["candidates"]) == len(sources)
    assert all(any(name in candidate for candidate in result["logsource"]["candidates"]) for name in sources)
    assert "OCI Audit Logs" not in result["query"]


def test_endpoint_categories_filter_event_type(tmp_path):
    result = compile_sample(tmp_path, {"category": "file_event"}, {"TargetFilename": "example.txt"})
    assert "'Event ID' = '11'" in result["query"]
    assert "'Event Type' = 'file_event'" in result["query"]


def test_windash_keeps_value_alternatives_inside_all(tmp_path):
    result = compile_sample(tmp_path, {"category": "process_creation"},
                            {"CommandLine|contains|windash|all": [" -flag", " marker"]},
                            sigma_value_escapes=True)
    clauses = result["query"]
    for dash in "-/–—―":
        assert f"* {dash}flag*" in clauses
    assert " and 'Command Line' like '* marker*'" in clauses


def test_sigma_escape_opt_in_and_regex_literal_wildcards(tmp_path):
    result = compile_sample(tmp_path, {"category": "file_event"},
                            {"TargetFilename|endswith": r"\\share\file\*\?"},
                            sigma_value_escapes=True)
    assert "matches" in result["query"]
    assert r"[*][?]" in result["query"]
    escaped = compile_sample(tmp_path, {"category": "file_event"},
                             {"TargetFilename|endswith": r"\\task.txt"}, sigma_value_escapes=True)
    assert r"*\\task.txt" in escaped["query"]
    assert r"*\\\\task.txt" not in escaped["query"]


@pytest.mark.parametrize(("pattern", "positive", "negative"), [
    (r"demo\d+'item", "prefix demo7'item suffix", "prefix demoX'item suffix"),
    (r"^demo\d+", "demo7 suffix", "prefix demo7"),
    (r"demo\d+$", "prefix demo7", "demo7 suffix"),
    (r"^demo\d+$", "demo7\n", "prefix demo7"),
    (r"^demo|item$", "demo suffix", "prefix demo suffix"),
    (r"^demo|item$", "prefix item", "item suffix"),
    (r"(?i)demo\d+", "prefix DEMO7 suffix", "prefix DEMOX suffix"),
    (r"(?m)^demo\d+$", "prefix\ndemo7\nsuffix", "prefix\n demo7\nsuffix"),
    (r"(?x) d e m o \d+ # fixture", "prefix demo7 suffix", "prefix de mo7 suffix"),
    (r"demo.7", "prefix\ndemo-7\nsuffix", "prefix demo\n7 suffix"),
], ids=["substring", "start-anchor", "end-anchor", "line-end",
        "first-alternative", "last-alternative", "ignore-case", "multiline",
        "verbose", "newlines"])
def test_agentic_sigma_regex_search_with_whole_string_matches(tmp_path, monkeypatch, pattern, positive, negative):
    source = {"category": "process_creation"}
    result = compile_sample(tmp_path, source, {"CommandLine|re": pattern})
    tree = agentic_ocl.parse(result["query"])
    fields = {"Log Source": "SOC Linux Syslog Logs", "Event Type": "process_creation"}

    def hit(value):
        return agentic_ocl.evaluate(tree, {**fields, "Command Line": value})

    assert hit(positive)
    assert not hit(negative)
    monkeypatch.setattr(agentic_ocl, "re", SimpleNamespace(search=re.fullmatch))
    assert hit(positive)
    assert not hit(negative)


def test_agentic_sigma_full_string_regex_keeps_its_anchors(tmp_path):
    result = compile_sample(tmp_path, {"category": "process_creation"},
                            {"CommandLine|re": r"(?i)\Ademo\d+\Z"})
    assert r"matches '(?i)\\Ademo\\d+\\Z'" in result["query"]


def test_unknown_modifier_is_refused(tmp_path, capsys):
    assert compile_sample(tmp_path, {"category": "proxy"}, {"cs-host|madeup": "example.org"}) is None
    assert "unsupported modifier: madeup" in capsys.readouterr().err


def test_agentic_has_its_own_manifest_surface():
    assert _query_surface(Path("agentic/example.json")) == "agentic"


def test_proxy_parser_exposes_proxy_taxonomy():
    from scripts.logsources.definitions import PROXY_EXAMPLE, PROXY_FIELD_MAPPINGS

    fields = {name: path for name, path, _ in PROXY_FIELD_MAPPINGS}
    assert fields["Request URL"] == "$.c-uri"
    assert fields["User Agent"] == "$.c-useragent"
    assert fields["DNS Query"] == "$.r-dns"
    assert PROXY_EXAMPLE["cs-host"].endswith(".example.org")


def test_dashboard_has_prefixed_overview_and_every_category():
    from scripts.dashboards.catalog import DASHBOARDS

    files = set((ROOT / "queries/agentic/dashboard").glob("*.json"))
    widgets = [widget for name, dashboard in DASHBOARDS.items() if name.startswith("agentic-")
               for widget in dashboard["widgets"]]
    assert len({widget["title"] for widget in widgets}) == len(widgets) == len(files)
    assert {ROOT / "queries" / widget["query_file"] for widget in widgets} == files
    assert all(widget["title"].startswith("agentic-") for widget in widgets)


def test_agentic_dashboard_saved_searches_fit_character_cap():
    files = sorted((ROOT / "queries/agentic/dashboard").glob("*.json"))
    assert files
    lengths = {path.name: len(json.loads(path.read_text())["query"]) for path in files}
    assert not {name: length for name, length in lengths.items() if length > 20_000}


def test_dashboard_parts_keep_every_rule_in_its_category_and_overview_groups():
    from scripts.dashboards.agentic import compiled_rules

    files = (ROOT / "queries/agentic/dashboard").glob("*.json")
    rows = [json.loads(path.read_text()) for path in files]

    def queries(title):
        return [row["query"] for row in rows
                if row["title"] == title or row["title"].startswith(f"{title} (part ")]

    for name, rule in compiled_rules(ROOT / "queries"):
        meta = rule["agentic"]
        predicate = f"({rule['query']})"
        category = meta["category"].replace("_", " ")
        for title in (category, "Hits by log source", "Top hosts", "Top users"):
            assert any(predicate in query for query in queries(f"agentic-{title}")), (name, title)
        for title, groups in (("Hits by framework", [meta["framework"]]),
                              ("Hits by tactic", rule["mitre_attack"]["tactics"])):
            for group in groups:
                alias = "hits_" + re.sub(r"[^a-z0-9]+", "_", group.lower())
                parts = (pipe for query in queries(f"agentic-{title}") for pipe in query.split(" | eval "))
                assert any(pipe.startswith(f"{alias} = if(") and predicate in pipe.split(" | stats ")[0]
                           for pipe in parts), (name, title, group)


def test_synthetic_cases_cover_all_source_category_pairs():
    from scripts.generate_agentic_attack_logs import cases, matches

    expected = {(source, data["agentic"]["category"])
                for path in (ROOT / "queries/agentic").glob("*.json")
                for data in [json.loads(path.read_text())] for source in data["logsource"]["candidates"]}
    samples = cases(seed=17)
    assert samples == cases(seed=17)
    assert {(case.source, case.category) for case in samples} == expected
    for case in samples:
        assert matches(case.query, case.source, case.positive), case.id
        assert not matches(case.query, case.source, case.negative), case.id

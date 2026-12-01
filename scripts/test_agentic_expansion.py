"""Offline behavior contracts for agentic endpoint, HTTP and Sigma expansion."""

import json
from pathlib import Path

import pytest
import yaml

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

    names = {path.parent.name for path in (ROOT / "rules/agentic").glob("*/*.yaml")}
    dashboard = DASHBOARDS["agentic-Attack detections"]
    titles = {widget["title"] for widget in dashboard["widgets"]}
    assert {f"agentic-{name.replace('_', ' ')}" for name in names} <= titles
    assert {"agentic-Hits by framework", "agentic-Hits by tactic", "agentic-Hits by log source",
            "agentic-Top hosts", "agentic-Top users"} <= titles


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

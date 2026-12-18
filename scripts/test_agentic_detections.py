"""Contract tests for the pinned ThreatDefence Sigma import."""

import json
import re
from pathlib import Path

import yaml

from scripts.convert_sigma import convert_rule, load_config
from sigma_converter.agentic import agentic_fields
from sigma_converter.modifiers import modifier_error

ROOT = Path(__file__).resolve().parents[1]
AGENTIC_RULES = ROOT / "rules/agentic"
COMMIT = "4fe185e671b52d94acdb1007372f72862d1df5c3"
UPSTREAM = "https://github.com/ThreatDefence/agentic-attack-detections"
AUTHOR = "ThreatDefence Pty Ltd and contributors (MIT)"
COPYRIGHT = "Copyright (c) 2026 ThreatDefence Pty Ltd and contributors"
MIT_TEXT = """
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def test_agentic_sigma_rules_compile_with_attribution_and_unique_ids():
    paths = sorted(AGENTIC_RULES.rglob("*.yaml"))
    assert paths, "No agentic Sigma rules found"
    summary = (ROOT / "docs/AGENTIC_ATTACK_DETECTIONS.md").read_text()
    imported = re.search(r"^\| Imported \| (\d+) \|$", summary, re.MULTILINE)
    assert imported, "Summary is missing its imported rule count"
    assert len(paths) == int(imported[1])

    existing_ids = set()
    for path in (ROOT / "rules").rglob("*"):
        if path.suffix in {".yaml", ".yml"} and not path.is_relative_to(AGENTIC_RULES):
            existing_ids.add((yaml.safe_load(path.read_text()) or {}).get("id"))

    field_map, logsource_map = load_config()
    source_pattern = re.compile(
        re.escape(f"{UPSTREAM}/blob/{COMMIT}/")
        + r"(?:frameworks/([^/]+)|(general|behaviors))/sigma/(?:[^/]+/)*([^/]+)\.yml"
    )
    expected_queries = {}
    for path in paths:
        rule = yaml.safe_load(path.read_text())
        assert rule["id"] and rule["id"] not in existing_ids, path
        existing_ids.add(rule["id"])
        assert rule["author"] == AUTHOR, path
        assert rule["version"] == 1, path
        source_refs = [
            match for ref in rule["references"]
            if (match := source_pattern.fullmatch(ref))
        ]
        assert len(source_refs) == 1, path
        match = source_refs[0]
        framework = match[1] or match[2]
        assert path.stem == f"{framework}_{match[3]}", path
        assert path.parent.name == (rule["logsource"].get("category") or rule["logsource"]["service"]), path

        result = convert_rule(path, field_map, logsource_map)
        assert result is not None, path
        assert result["logsource"]["candidates"] != ["OCI Audit Logs"], path
        assert not result.get("logsource_fallback"), path

        query_name = f"{path.stem}.json"
        assert query_name not in expected_queries, path
        expected_queries[query_name] = (rule["id"], result["query"])

    compiled_paths = sorted((ROOT / "queries/agentic").glob("*.json"))
    assert {path.name for path in compiled_paths} == expected_queries.keys()
    for compiled_path in compiled_paths:
        compiled = json.loads(compiled_path.read_text())
        sigma_id, query = expected_queries[compiled_path.name]
        assert compiled["sigma_id"] == sigma_id, compiled_path
        assert compiled["query"] == query, compiled_path


def agentic_selections():
    for path in sorted(AGENTIC_RULES.rglob("*.yaml")):
        detection = yaml.safe_load(path.read_text())["detection"]
        for name, selection in detection.items():
            if name not in {"condition", "timeframe"}:
                yield path, selection


def test_agentic_sigma_fields_and_modifiers_are_supported():
    field_map = agentic_fields(load_config()[0])
    for path, selection in agentic_selections():
        entries = selection if isinstance(selection, list) else [selection]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for key in entry:
                field, *modifiers = key.split("|")
                assert field_map.get(field), (path, field)
                assert modifier_error([token.strip().lower() for token in modifiers]) is None, (path, key)


def test_agentic_escaped_values_require_explicit_sigma_semantics():
    def strings(value):
        if isinstance(value, dict):
            for item in value.values():
                yield from strings(item)
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)
        elif isinstance(value, str):
            yield value

    for path, selection in agentic_selections():
        if any("\\\\" in value for value in strings(selection)):
            assert yaml.safe_load(path.read_text()).get("sigma_value_escapes") is True, path


def test_summary_counts_account_for_every_upstream_rule():
    summary = (ROOT / "docs/AGENTIC_ATTACK_DETECTIONS.md").read_text()
    table = dict(re.findall(r"^\| ([^|]+?) \| (\d+) \|$", summary, re.MULTILINE))
    excluded_rows = [line for line in summary.splitlines() if line.startswith("| `")]
    assert int(table["Imported at PR #28"]) == 53
    assert int(table["Imported"]) + len(excluded_rows) == int(table["Upstream Sigma total"])
    assert int(table["Unmapped"]) == len(excluded_rows)


def test_agentic_third_party_notice_contains_full_mit_license():
    path = AGENTIC_RULES / "LICENSE.ThreatDefence-agentic-attack-detections.txt"
    assert path.is_file(), "Missing ThreatDefence MIT notice"
    notice = path.read_text()
    assert COPYRIGHT in notice
    assert " ".join(MIT_TEXT.split()) in " ".join(notice.split())
    assert UPSTREAM in notice
    assert COMMIT in notice


def test_legacy_escape_rules_keep_their_literal_backslash_counts():
    from scripts.convert_sigma import load_existing_query_index

    fields, sources = load_config()
    index = load_existing_query_index(ROOT / "queries")
    checked = 0
    for path in (ROOT / "rules").rglob("*.yaml"):
        if path.is_relative_to(AGENTIC_RULES):
            continue
        rule = yaml.safe_load(path.read_text())
        multi_backslash = set()
        for name, selection in rule.get("detection", {}).items():
            if name in {"condition", "timeframe"}:
                continue
            for row in selection if isinstance(selection, list) else [selection]:
                if not isinstance(row, dict):
                    continue
                for key, values in row.items():
                    if "re" in key.split("|")[1:]:
                        continue
                    for value in values if isinstance(values, list) else [values]:
                        if isinstance(value, str) and "\\\\" in value:
                            multi_backslash.add(value.replace("\\", "\\\\").replace("'", "\\'"))
        if multi_backslash:
            assert not rule.get("sigma_value_escapes"), path
            fresh = convert_rule(path, fields, sources)["query"]
            compiled = json.loads((ROOT / "queries" / index[rule["id"]]).read_text())["query"]
            assert all(value in fresh and value in compiled for value in multi_backslash), path
            checked += 1
    assert checked >= 8

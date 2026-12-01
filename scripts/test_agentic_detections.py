"""Contract tests for the pinned ThreatDefence Sigma import."""

import json
import re
from pathlib import Path

import yaml

from scripts.convert_sigma import convert_rule, load_config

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
        assert path.parent.name == rule["logsource"]["category"], path

        result = convert_rule(path, field_map, logsource_map)
        assert result is not None, path
        assert result["logsource"]["candidates"] != ["OCI Audit Logs"], path
        assert not result.get("logsource_fallback"), path

        query_name = f"{path.stem}.json"
        assert query_name not in expected_queries, path
        expected_queries[query_name] = rule["id"]

    compiled_paths = sorted((ROOT / "queries/agentic").glob("*.json"))
    assert {path.name for path in compiled_paths} == expected_queries.keys()
    for compiled_path in compiled_paths:
        compiled = json.loads(compiled_path.read_text())
        assert compiled["sigma_id"] == expected_queries[compiled_path.name], compiled_path


def test_agentic_third_party_notice_contains_full_mit_license():
    path = AGENTIC_RULES / "LICENSE.ThreatDefence-agentic-attack-detections.txt"
    assert path.is_file(), "Missing ThreatDefence MIT notice"
    notice = path.read_text()
    assert COPYRIGHT in notice
    assert " ".join(MIT_TEXT.split()) in " ".join(notice.split())
    assert UPSTREAM in notice
    assert COMMIT in notice

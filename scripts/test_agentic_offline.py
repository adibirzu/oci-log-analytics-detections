"""Contract tests for the seeded, parser-backed agentic controls."""

import json

import pytest
import yaml

from scripts import generate_agentic_attack_logs as harness
from scripts.logsources.agentic_sources import source_registry

SOURCES = source_registry()


@pytest.fixture(scope="module")
def samples():
    return harness.cases(seed=17)


def test_every_rule_binding_has_a_hit_and_a_one_field_near_miss(samples):
    rules = {
        row["sigma_id"]: (name, row)
        for name, row in harness.compiled_rules(harness.QUERIES)
    }
    sigma_ids = {
        yaml.safe_load(path.read_text())["id"]
        for path in (harness.ROOT / "rules/agentic").rglob("*.yaml")
    }
    assert rules.keys() == sigma_ids
    bindings = {
        (rule_id, source)
        for rule_id, (_, row) in rules.items()
        for source in row["logsource"]["candidates"]
    }
    actual = {(case.id, case.source): case for case in samples}
    exceptions = harness.fixture_exceptions()
    assert len(actual) == len(samples)
    assert set(actual).isdisjoint(exceptions)
    assert set(actual) | set(exceptions) == bindings
    assert all(reason.strip() for reason in exceptions.values())
    for case in samples:
        positive = harness.parser_fields(case.source, harness.raw_line(case.positive))
        negative = harness.parser_fields(case.source, harness.raw_line(case.negative))
        changes = {path for field, path, _ in SOURCES[case.source].fields
                   if positive.get(field) != negative.get(field)}
        assert len(changes) == 1, (case.id, case.source, changes)
        assert harness.matches(case.query, case.source, case.positive), (case.id, case.source)
        assert not harness.matches(case.query, case.source, case.negative), (case.id, case.source)


def test_fixture_generation_is_seeded_and_independent_of_compiled_predicates(samples, monkeypatch):
    assert harness.ndjson_batches(samples) == harness.ndjson_batches(harness.cases(seed=17))
    assert harness.ndjson_batches(samples) != harness.ndjson_batches(harness.cases(seed=18))
    rules = list(harness.compiled_rules(harness.QUERIES))
    monkeypatch.setattr(harness, "compiled_rules", lambda _: (
        (name, {**row, "query": "'Log Source' = 'Fixture Sentinel Source'"}) for name, row in rules
    ))
    changed = harness.cases(seed=17)
    assert harness.ndjson_batches(changed) == harness.ndjson_batches(samples)
    report = harness.offline_results(changed, seed=17)
    assert report["counts"]["MISS"] == len(samples)


def test_derived_command_lines_use_a_synthetic_executable_marker(samples):
    overrides = harness.fixture_rows("overrides")
    for case in samples:
        if (case.id, case.source) in overrides:
            continue
        for event in (case.positive, case.negative):
            fields = harness.parser_fields(case.source, harness.raw_line(event))
            for name in ("Command Line", "Parent Command Line"):
                assert name not in fields or fields[name].startswith("offline-fixture "), (
                    case.id, case.source, name
                )


@pytest.mark.parametrize("source", SOURCES.values(), ids=lambda spec: spec.internal)
def test_raw_json_projects_source_parser_fields(source):
    raw = json.dumps(source.sample)
    expected = {"Log Source": source.display}
    for display, path, _ in source.fields:
        value = source.sample
        for key in path.removeprefix("$.").split("."):
            value = value.get(key, {}) if isinstance(value, dict) else {}
        if value != {}:
            expected[display] = value
    assert len(expected) > 2
    assert harness.parser_fields(source.display, raw) == expected
    with pytest.raises(ValueError):
        harness.parser_fields(source.display, "not a JSON record")


def test_report_is_fresh_and_lists_cross_hits(samples, tmp_path):
    report = harness.offline_results(samples, seed=17)
    report_path = harness.ROOT / "docs/AGENTIC_OFFLINE_TEST_RESULTS.md"
    assert report_path.is_file()
    assert report_path.read_text() == harness.render_report(report)
    assert all((harness.ROOT / row["rule_file"]).is_file() for row in report["bindings"])
    assert report["counts"]["HIT"] == len(samples) and report["counts"]["MISS"] == 0
    assert report["counts"]["near_miss_hits"] == 0
    assert report["counts"]["cross_hits"] == len(report["cross_hits"]) > 0
    assert all(hit["sigma_id"] != hit["fixture_sigma_id"] for hit in report["cross_hits"])
    assert harness.main(["--output", str(tmp_path), "--check"]) == 0
    assert json.loads((tmp_path / "offline-results.json").read_text()) == report

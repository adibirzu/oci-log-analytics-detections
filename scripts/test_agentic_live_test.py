"""Create-only agentic harness behavior with mocked clients."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest


def test_default_dry_run_and_explicit_profile(capsys):
    from scripts import agentic_live_test as live

    assert live.main([]) == 0
    plan = capsys.readouterr().out
    assert "agentic-detection-test" in plan
    assert "Upload 1044 synthetic records and evaluate 335 rules." in plan
    for args in (["--live"], ["--live", "--profile", "DEFAULT"]):
        with pytest.raises(SystemExit) as exc:
            live.main(args)
        assert exc.value.code == 2


def test_existing_resource_is_reused():
    from scripts.agentic_live_resources import ensure

    client = Mock()
    existing = SimpleNamespace(display_name="agentic-example", id="private-id")
    inventory = []
    assert ensure("saved search", "agentic-example", [existing], client.create, inventory) == existing
    assert inventory == [{"type": "saved search", "display_name": "agentic-example", "status": "reused"}]
    assert client.mock_calls == []


def test_create_only_rejects_unscoped_resource_name():
    from scripts.agentic_live_resources import ensure

    client = Mock()
    with pytest.raises(ValueError):
        ensure("dashboard", "other-dashboard", [], client.create, [])
    assert client.mock_calls == []


def test_provider_error_is_not_written_to_report(tmp_path, capsys, monkeypatch):
    from scripts import agentic_live_test as live

    def failure(*args):
        raise RuntimeError("private-id secret-namespace secret-region secret-compartment")

    monkeypatch.setattr(live, "run_live", failure)
    assert live.main(["--live", "--profile", "demo", "--output", str(tmp_path)]) == 1
    output = capsys.readouterr().out + capsys.readouterr().err
    for path in tmp_path.iterdir():
        output += path.read_text()
    for secret in ("private-id", "secret-namespace", "secret-region", "secret-compartment"):
        assert secret not in output


def test_upload_requires_exact_documented_log_group_scope():
    from scripts.agentic_live_resources import query_hits

    client = Mock()
    client.query.return_value.data = SimpleNamespace(items=[{}], total_count=1)
    assert query_hits(client, "private-namespace", "private-compartment",
                      "'Log Source' = 'SOC Proxy Logs'", "agentic-run", None, None) == 1
    details = client.query.call_args.kwargs["query_details"]
    assert "'Log Group' = 'agentic-detection-test'" in details.query_string
    assert "agentic-run" in details.query_string
    assert not details.compartment_id_in_subtree


def test_query_hit_count_can_cover_expanded_fixture_batch():
    from scripts.agentic_live_resources import query_hits

    client = Mock()
    client.query.return_value.data = SimpleNamespace(items=[], total_count=1044)
    hits = query_hits(client, "test-scope", "test-target", None, "agentic-run", None, None,
                      max_count=1045)
    assert hits == 1044
    details = client.query.call_args.kwargs["query_details"]
    assert details.max_total_count == 1045
    assert details.should_include_total_count


def test_unavailable_parser_or_source_stops_before_upsert():
    from scripts.agentic_live_resources import check_sources, HarnessStop

    client = Mock()
    client.list_sources.return_value = SimpleNamespace(data=SimpleNamespace(items=[]), headers={})
    with pytest.raises(HarnessStop, match="Missing compatible log sources"):
        check_sources(client, "private-namespace", "private-compartment", {"SOC Proxy Logs"}, {}, [])
    assert [call[0] for call in client.mock_calls] == ["list_sources"]


def test_reused_binding_reads_only_existing_resources():
    from scripts.agentic_live_resources import check_sources
    from scripts.logsources.agentic_sources import PROXY

    def response(data):
        return SimpleNamespace(data=data, headers={})

    client = Mock()
    source = SimpleNamespace(display_name=PROXY.display, name=PROXY.internal,
                             parsers=[SimpleNamespace(name=PROXY.parser, is_default=True)])
    time_field = SimpleNamespace(name="time", display_name="Time", data_type="Time")
    marker = SimpleNamespace(field=time_field, storage_field_name="time", structured_column_info="$.timestamp")
    client.list_sources.return_value = response(SimpleNamespace(items=[source]))
    client.list_fields.return_value = response(SimpleNamespace(items=[time_field]))
    client.get_source.return_value = response(source)
    client.get_parser.return_value = response(SimpleNamespace(type="JSON", field_maps=[marker]))
    inventory = []
    assert check_sources(client, "private-namespace", "private-compartment", {PROXY.display},
                         {PROXY.display: {"time"}}, inventory) == {PROXY.display: PROXY.internal}
    assert [row["status"] for row in inventory] == ["reused", "reused", "reused"]
    assert [call[0] for call in client.mock_calls] == ["list_sources", "list_fields", "get_source", "get_parser"]


def test_new_log_group_uses_native_create_and_prefix():
    from scripts.agentic_live_resources import GROUP, log_group

    client = Mock()
    group = SimpleNamespace(display_name=GROUP, id="private-id")
    client.list_log_analytics_log_groups.return_value = SimpleNamespace(data=SimpleNamespace(items=[]), headers={})
    client.create_log_analytics_log_group.return_value = SimpleNamespace(data=group)
    inventory = []
    assert log_group(client, "private-namespace", "private-compartment", inventory) == group
    assert client.create_log_analytics_log_group.call_args.args[1].display_name == GROUP
    assert inventory == [{"type": "log group", "display_name": GROUP, "status": "created"}]
    assert [call[0] for call in client.mock_calls] == ["list_log_analytics_log_groups", "create_log_analytics_log_group"]


@pytest.mark.parametrize("existing", [False, True])
def test_dashboard_and_searches_create_or_reuse_prefixed_resources(existing):
    from scripts.agentic_live_resources import dashboard
    from dashboards.agentic import NAME
    from dashboards.catalog import DASHBOARDS

    def listed(names):
        rows = [SimpleNamespace(display_name=name, id="private-id") for name in names] if existing else []
        return SimpleNamespace(data=rows, headers={})

    names = [widget["title"] for widget in DASHBOARDS[NAME]["widgets"]]
    client = Mock()
    client.list_management_dashboards.return_value = listed([NAME])
    client.list_management_saved_searches.return_value = listed(names)
    result = SimpleNamespace(data=SimpleNamespace(id="private-id"))
    client.create_management_saved_search.return_value = result
    client.create_management_dashboard.return_value = result
    inventory = []
    dashboard(client, "private-compartment", inventory)
    assert {row["status"] for row in inventory} == {"reused" if existing else "created"}
    assert {row["display_name"] for row in inventory} == {NAME, *names}
    assert all(row["display_name"].startswith("agentic-") for row in inventory)
    called = {call[0] for call in client.mock_calls}
    assert called == ({"list_management_dashboards", "list_management_saved_searches"} if existing else {
        "list_management_dashboards", "list_management_saved_searches",
        "create_management_saved_search", "create_management_dashboard",
    })
    if not existing:
        details = client.create_management_dashboard.call_args.args[0]
        assert details.compartment_id == "private-compartment"
        assert len(details.tiles) == len(names)

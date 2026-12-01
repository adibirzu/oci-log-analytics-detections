"""Create-only agentic harness behavior with mocked clients."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import oci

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


def test_provider_error_is_not_written_to_report(tmp_path, capsys, monkeypatch):
    from scripts import agentic_live_test as live

    def failure(*args):
        raise RuntimeError("private-id secret-namespace secret-region secret-compartment")

    monkeypatch.setattr(live, "run_live", failure)
    assert live.main(["--live", "--profile", "demo", "--compartment-name", "sandbox", "--output", str(tmp_path)]) == 1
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


TARGET = "sandbox"
TENANCY_ID = "ocid" + "1.tenancy.fixture"
COMPARTMENT_ID = "ocid" + "1.compartment.fixture"
NAMESPACE = "fixtureNamespace0ax19z"
REQUEST_ID = "fixture-request-377923"


def response(data, page=None):
    return SimpleNamespace(data=data, headers={"opc-next-page": page} if page else {})


def service_error(status, message):
    return oci.exceptions.ServiceError(status, "FixtureCode", {"opc-request-id": REQUEST_ID}, message)


@pytest.fixture
def provider(monkeypatch, tmp_path):
    from scripts import agentic_live_test as live
    import oci_config

    config = Mock(return_value={"tenancy": TENANCY_ID})
    identity, la, md = Mock(), Mock(), Mock()
    monkeypatch.setattr(oci.config, "from_file", config)
    monkeypatch.setattr(oci.identity, "IdentityClient", Mock(return_value=identity))
    monkeypatch.setattr(oci.log_analytics, "LogAnalyticsClient", Mock(return_value=la))
    monkeypatch.setattr(oci.management_dashboard, "DashxApisClient", Mock(return_value=md))
    guard = Mock()
    monkeypatch.setattr(oci_config, "assert_write_allowed", guard)
    compartments = [SimpleNamespace(name=TARGET, id=COMPARTMENT_ID, lifecycle_state="ACTIVE")]
    identity.list_compartments.side_effect = lambda *a, **k: response(compartments)
    la.list_namespaces.return_value = response(SimpleNamespace(items=[
        SimpleNamespace(namespace_name=NAMESPACE, is_onboarded=True),
    ]))
    fields = {
        "Time": SimpleNamespace(name="time", display_name="Time", data_type="Time"),
        "Message": SimpleNamespace(name="msg", display_name="Message", data_type="String"),
        "User": SimpleNamespace(name="user", display_name="User", data_type="String"),
    }
    parsers, sources, searches, dashboards, groups, uploads = {}, {}, {}, {}, {}, {}

    def add_field(_, details, **kwargs):
        assert details.name is None
        assert details.display_name.startswith("agentic-")
        assert details.display_name not in fields
        row = SimpleNamespace(
            name=f"field{len(fields)}", display_name=details.display_name, data_type=details.data_type,
            is_multi_valued=details.is_multi_valued,
        )
        fields[row.display_name] = row
        return response(row)

    def put_named(store, details):
        assert details.name.startswith("agentic-") and details.display_name.startswith("agentic-")
        assert details.name not in store
        store[details.name] = details
        return response(details)

    def lookup(store, key):
        if key not in store:
            raise service_error(404, "Missing fixture")
        return response(store[key])

    def add_resource(store, details):
        assert details.display_name.startswith("agentic-")
        assert all(row.display_name != details.display_name for row in store.values())
        key = f"internal-fixture-{len(store)}"
        values = {attr: getattr(details, attr) for attr in details.attribute_map}
        row = SimpleNamespace(**(values | {"id": key}))
        store[key] = row
        return response(row)

    la.list_fields.side_effect = lambda *a, **k: response(SimpleNamespace(items=list(fields.values())))
    la.upsert_field.side_effect = add_field
    la.get_parser.side_effect = lambda _, key, **k: lookup(parsers, key)
    la.list_parsers.side_effect = lambda *a, **k: response(SimpleNamespace(items=list(parsers.values())))
    la.upsert_parser.side_effect = lambda _, d, **k: put_named(parsers, d)
    la.list_sources.side_effect = lambda *a, **k: response(SimpleNamespace(items=list(sources.values())))
    la.get_source.side_effect = lambda _, key, *a, **k: lookup(sources, key)
    la.upsert_source.side_effect = lambda _, d, **k: put_named(sources, d)
    la.list_log_analytics_log_groups.side_effect = lambda *a, **k: response(list(groups.values()))
    la.create_log_analytics_log_group.side_effect = lambda _, d, **k: add_resource(groups, d)
    md.list_management_saved_searches.side_effect = lambda *a, **k: response(list(searches.values()))
    md.get_management_saved_search.side_effect = lambda key, **k: lookup(searches, key)
    md.create_management_saved_search.side_effect = lambda d, **k: add_resource(searches, d)
    md.list_management_dashboards.side_effect = lambda *a, **k: response(list(dashboards.values()))
    md.get_management_dashboard.side_effect = lambda key, **k: lookup(dashboards, key)
    md.create_management_dashboard.side_effect = lambda d, **k: add_resource(dashboards, d)

    def upload(**kwargs):
        assert kwargs["namespace_name"] == NAMESPACE
        assert kwargs["opc_meta_loggrpid"] in groups
        source = sources[kwargs["log_source_name"]]
        assert source.display_name.startswith("agentic-")
        assert kwargs["upload_name"].startswith("agentic-") and kwargs["filename"].startswith("agentic-")
        body = kwargs["upload_log_file_body"].read()
        rows = [json.loads(line) for line in body.splitlines()]
        assert rows and all(row["agentic_case"].startswith("agentic-") for row in rows)
        ref = f"upload-ref-{len(uploads)}"
        uploads[ref] = (kwargs["filename"], rows)
        return response(SimpleNamespace(reference=ref))

    la.list_uploads.return_value = response([])
    la.upload_log_file.side_effect = upload
    la.list_upload_files.side_effect = lambda _, ref, **k: response(SimpleNamespace(items=[
        SimpleNamespace(name=uploads[ref][0], status="SUCCESSFUL"),
    ]))

    def query(**kwargs):
        assert kwargs["namespace_name"] == NAMESPACE
        details = kwargs["query_details"]
        q = details.query_string
        assert details.compartment_id == COMPARTMENT_ID and not details.compartment_id_in_subtree
        assert details.time_filter.time_start < details.time_filter.time_end
        assert "'Log Group' = 'agentic-detection-test'" in q and '"agentic_case": "agentic-' in q
        if "'Log Source'" not in q:
            count = 1044
        else:
            assert "'Log Source' = 'SOC " not in q and "'Log Source' = 'Azure " not in q
            count = 0 if '-negative"' in q else 1
        return response(SimpleNamespace(total_count=count, items=[]))

    la.query.side_effect = query
    args = ["--live", "--profile", "fixture-profile", "--compartment-name", TARGET,
            "--output", str(tmp_path)]

    def run(*extra):
        return live.main([*args, *extra])

    def report():
        return json.loads((tmp_path / "live-results.json").read_text())

    return SimpleNamespace(
        run=run, report=report, la=la, md=md, config=config, identity=identity, guard=guard, compartments=compartments,
        fields=fields, parsers=parsers, sources=sources, searches=searches, dashboards=dashboards,
        groups=groups, uploads=uploads, query=query,
    )


@pytest.fixture(scope="module")
def agentic_dashboard_sizes():
    from scripts.dashboards.catalog import DASHBOARDS

    return {f"{name} (adidemo test)": len(config["widgets"]) for name, config in DASHBOARDS.items()
            if name.startswith("agentic-")}


def test_dry_run_and_invalid_modes_never_call_clients(provider):
    from scripts import agentic_live_test as live

    assert live.main([]) == 0
    for args in (["--provision-clones"], ["--live", "--profile", "fixture-profile"],
                 ["--i-understand-prod", "--live", "--profile", "fixture-profile", "--compartment-name", TARGET]):
        with pytest.raises(SystemExit) as exc:
            live.main(args)
        assert exc.value.code == 2
    for mock in (provider.identity, provider.la, provider.md, provider.config):
        assert mock.mock_calls == []


@pytest.mark.parametrize("cap", ["bytes", "records"])
def test_caps_stop_before_writes(provider, monkeypatch, cap):
    from scripts import agentic_live_test as live

    args = ["--max-upload-bytes", "1"] if cap == "bytes" else []
    if cap == "records":
        monkeypatch.setattr(live, "MAX_UPLOAD_RECORDS", 1043, raising=False)
    assert provider.run("--provision-clones", *args) == 1
    assert cap in provider.report()["error"]
    assert provider.config.mock_calls == []
    assert provider.la.mock_calls == []


def test_compartment_is_exact_and_ambiguous_across_pages(provider):
    def list_compartments(*args, **kwargs):
        if kwargs.get("page"):
            return response([SimpleNamespace(name=TARGET, id="second", lifecycle_state="ACTIVE")])
        return response(provider.compartments, "page-two")

    provider.identity.list_compartments.side_effect = list_compartments
    assert provider.run("--provision-clones") == 1
    assert "ambiguous" in provider.report()["error"]
    assert provider.identity.list_compartments.call_count == 2
    assert provider.identity.list_compartments.call_args.kwargs["name"] == TARGET
    assert provider.la.mock_calls == []


def test_guard_denial_stops_before_log_analytics(provider):
    import oci_config

    provider.guard.side_effect = oci_config.ProdWriteGuardError(NAMESPACE)
    assert provider.run("--provision-clones") == 1
    assert "production write guard" in provider.report()["error"]
    assert provider.guard.call_args.args == (COMPARTMENT_ID,)
    assert provider.guard.call_args.kwargs["profile"] == "fixture-profile"
    assert not provider.guard.call_args.kwargs.get("override")
    assert provider.la.mock_calls == []


def test_missing_clones_without_provision_does_not_write(provider):
    assert provider.run() == 1
    assert not any(call[0].startswith(("upsert_", "create_", "upload_")) for call in provider.la.mock_calls)
    assert provider.md.mock_calls == []


def test_conflicting_original_field_stops_without_writes(provider):
    provider.fields["User"].data_type = "Time"
    assert provider.run("--provision-clones") == 1
    assert "User" in provider.report()["error"] and "type" in provider.report()["error"]
    assert not any(call[0].startswith(("upsert_", "create_", "upload_")) for call in provider.la.mock_calls)


def test_lookup_denial_is_not_absence(provider):
    provider.la.get_parser.side_effect = service_error(403, NAMESPACE)
    assert provider.run("--provision-clones") == 1
    provider.la.upsert_parser.assert_not_called()
    provider.la.upload_log_file.assert_not_called()


def test_create_only_run_and_repeat(provider, tmp_path, agentic_dashboard_sizes):
    provider.sources["socProxySource"] = SimpleNamespace(name="socProxySource", display_name="SOC Proxy Logs")
    provider.run("--provision-clones")
    report = provider.report()
    assert report["stage"] == "complete", report.get("error")
    assert len(report["rules"]) == 522 and len({row["id"] for row in report["rules"]}) == 335
    assert all(row["result"] in {"HIT", "MISS"} for row in report["rules"])
    expected_searches = sum(agentic_dashboard_sizes.values())
    assert len(report["dashboard_queries"]) == expected_searches
    assert all(row["result"] == "ACCEPTED" for row in report["dashboard_queries"])
    assert len(provider.parsers) == 9 and len(provider.sources) == 10 and len(provider.uploads) == 9
    assert len(provider.searches) == expected_searches
    assert {row.display_name: len(row.tiles) for row in provider.dashboards.values()} == agentic_dashboard_sizes
    for search in provider.searches.values():
        query = search.ui_config["queryString"]
        assert len(query) <= 20_000
        assert "'Log Source' = 'agentic-" in query
        assert "'Log Group' = 'agentic-detection-test'" in query
    for call in provider.la.query.call_args_list:
        details = call.kwargs["query_details"]
        if not details.should_include_total_count:
            assert len(details.query_string) <= 20_000
    assert provider.la.upsert_field.call_count > 0
    assert "'agentic-Command Line'" in "\n".join(
        call.kwargs["query_details"].query_string for call in provider.la.query.call_args_list
    )
    assert sum(len(rows) for _, rows in provider.uploads.values()) == 1044
    first_run = [row["agentic_case"] for _, rows in provider.uploads.values() for row in rows]
    provider.la.reset_mock()
    provider.md.reset_mock()
    provider.run("--provision-clones")
    assert provider.report()["stage"] == "complete"
    assert len(provider.uploads) == 18
    assert all(row["status"] == "reused" for row in provider.report()["resources"] if row["type"] != "upload")
    assert all(row["agentic_case"] not in first_run for _, rows in list(provider.uploads.values())[9:] for row in rows)
    assert {call[0] for call in provider.identity.mock_calls} == {"list_compartments"}
    for mock in (provider.la, provider.md):
        assert all(call[0].startswith(("list_", "get_", "query", "upload_")) for call in mock.mock_calls)
    resources = (tmp_path / "live-resources.md").read_text()
    assert "agentic-Attack detections (adidemo test)" in resources and "reused" in resources
    assert sorted(p.name for p in tmp_path.iterdir()) == ["live-resources.md", "live-results.json", "live-results.md"]


@pytest.mark.parametrize("kind", ["parser", "log source", "saved search", "dashboard"])
def test_existing_definition_drift_is_refused(provider, kind):
    provider.run("--provision-clones")
    key = {
        "parser": provider.parsers, "log source": provider.sources,
        "saved search": provider.searches, "dashboard": provider.dashboards,
    }[kind]
    next(row for row in key.values() if row.display_name.startswith("agentic-")).description = "altered"
    provider.la.reset_mock()
    provider.md.reset_mock()
    assert provider.run("--provision-clones") == 1
    assert kind in provider.report()["error"]
    for mock in (provider.la, provider.md):
        assert not any(call[0].startswith(("upsert_", "create_", "delete_", "update_")) for call in mock.mock_calls)


@pytest.mark.parametrize("operation", ["query", "create"])
def test_oversized_dashboard_search_skips_only_its_widget(provider, operation, tmp_path, capsys, agentic_dashboard_sizes):
    from scripts.agentic_live_test import QUERIES
    from scripts.dashboards.agentic import QUERY_DIR

    private_message = f"Request payload too large {TENANCY_ID} {NAMESPACE} {REQUEST_ID}"
    tactic_path = min((QUERIES / QUERY_DIR).glob("tactic*.json"))
    selected = json.loads(tactic_path.read_text())
    selected_alias = selected["query"].split(" | eval ", 1)[1].split(" = ", 1)[0]
    expected_searches = sum(agentic_dashboard_sizes.values()) - 1

    def query(**kwargs):
        details = kwargs["query_details"]
        q = details.query_string
        if '-positive"' in q and "'Log Source' = 'agentic-" in q and not getattr(query, "raised", False):
            query.raised = True
            raise service_error(400, f"Bad query {TENANCY_ID} {NAMESPACE} {REQUEST_ID}")
        if operation == "query" and not details.should_include_total_count and f" | eval {selected_alias} = " in q:
            raise service_error(413, private_message)
        return provider.query(**kwargs)

    create = provider.md.create_management_saved_search.side_effect

    def save(details, **kwargs):
        if operation == "create" and details.display_name == selected["title"]:
            raise service_error(400, private_message)
        return create(details, **kwargs)

    provider.la.query.side_effect = query
    provider.md.create_management_saved_search.side_effect = save
    assert provider.run("--provision-clones") == 1
    report = provider.report()
    assert report["stage"] == "complete"
    assert any(row["result"] == "ERROR" and "400" in row["error"] for row in report["rules"])
    tactic = next(row for row in report["dashboard_queries"] if row["title"] == selected["title"])
    assert tactic["result"] == ("REJECTED" if operation == "query" else "ACCEPTED")
    assert len(provider.searches) == sum(len(row.tiles) for row in provider.dashboards.values()) == expected_searches
    assert any(row["display_name"] == tactic["title"] and row["status"] == "skipped" for row in report["resources"])
    captured = capsys.readouterr()
    output = captured.out + captured.err + "\n".join(path.read_text() for path in tmp_path.iterdir())
    for secret in (TENANCY_ID, COMPARTMENT_ID, NAMESPACE, REQUEST_ID, "internal-fixture-"):
        assert secret not in output
    provider.run("--provision-clones")
    assert provider.report()["stage"] == "complete"
    assert len(provider.searches) == expected_searches and len(provider.dashboards) == len(agentic_dashboard_sizes)


def test_query_rewrite_preserves_literals_and_group_by():
    from scripts.agentic_live_resources import rewrite_query

    query = (
        "('Log Source' = 'SOC Proxy Logs' and 'Command Line' = 'SOC Proxy Logs' "
        "and User = 'Log Source') | stats count by 'Log Source', User"
    )
    assert rewrite_query(query, {"Command Line": "agentic-Command Line", "User": "agentic-User"}) == (
        "('Log Source' = 'agentic-SOC Proxy Logs' and 'agentic-Command Line' = 'SOC Proxy Logs' "
        "and 'agentic-User' = 'Log Source') | stats count by 'Log Source', 'agentic-User'"
    )


@pytest.mark.parametrize("query", [
    "'Log Source' like 'SOC Proxy Logs'",
    "'Log Source' in ('SOC Proxy Logs')",
    "'Log Source' = 'Unknown Logs'",
    "'Host Name' = 'SOC Proxy Logs'",
    "'Log Source' = 'SOC Proxy Logs' or 'Log Source' != 'SOC Linux Syslog Logs'",
])
def test_query_rewrite_refuses_ambiguous_source_reference(query):
    from scripts.agentic_live_resources import HarnessStop, rewrite_query

    with pytest.raises(HarnessStop):
        rewrite_query(query, {})


def test_visibility_deadline_stops_before_detection_queries(provider, monkeypatch):
    from dashboards import validation

    def expire(*args):
        raise TimeoutError(REQUEST_ID)

    monkeypatch.setattr(validation, "query_deadline", expire)
    assert provider.run("--provision-clones", "--timeout", "1") == 1
    assert "Timed out waiting" in provider.report()["error"]
    assert provider.la.upload_log_file.call_count == 9
    provider.la.query.assert_not_called()
    assert provider.md.mock_calls == []


def test_rewrite_refuses_expression_as_source_operand():
    from scripts.agentic_live_resources import HarnessStop, rewrite_query

    with pytest.raises(HarnessStop):
        rewrite_query("'Log Source' = 'SOC Proxy Logs' + 'x'", {})


def test_same_display_name_with_different_internal_source_is_not_absent(provider):
    provider.sources["other-source"] = SimpleNamespace(
        name="other-source", display_name="agentic-Azure Activity Logs",
    )
    assert provider.run("--provision-clones") == 1
    assert "occupies its clone display name" in provider.report()["error"]
    provider.la.upsert_source.assert_not_called()
    provider.la.upload_log_file.assert_not_called()


def test_existing_upload_container_stops_before_upload(provider):
    provider.la.list_uploads.side_effect = lambda _, name, **k: response([SimpleNamespace(name=name)])
    assert provider.run("--provision-clones") == 1
    assert "upload container already exists" in provider.report()["error"]
    provider.la.upload_log_file.assert_not_called()


def test_existing_parser_with_field_expression_is_not_identical(provider):
    provider.run("--provision-clones")
    first = next(iter(provider.parsers.values()))
    first.field_maps[0].parser_field_expression = "different extraction"
    provider.la.reset_mock()
    result = provider.run("--provision-clones")
    assert result == 1
    assert "existing parser" in provider.report()["error"]
    provider.la.upsert_parser.assert_not_called()
    provider.la.upload_log_file.assert_not_called()


def test_server_memory_limit_is_not_a_saved_search_size_rejection():
    from scripts.agentic_live_resources import oversized

    assert not oversized(service_error(400, "Query exceeded the memory limit."))


def test_live_never_resolves_an_implicit_profile_or_compartment(provider, monkeypatch):
    import sys
    import oci_config

    for name in ("deploy_dashboard", "dashboards.builders", "dashboards.validation"):
        monkeypatch.delitem(sys.modules, name, raising=False)

    def wrong_target():
        raise AssertionError("Implicit OCI target resolution")

    monkeypatch.setattr(oci_config, "resolve_tenancy_id", wrong_target)
    monkeypatch.setattr(oci_config, "resolve_compartment_id", wrong_target)
    result = provider.run("--provision-clones")
    assert result == 0
    provider.config.assert_called_once_with(profile_name="fixture-profile")

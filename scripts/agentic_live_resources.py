"""Bounded OCI operations for the operator-run agentic live test."""

import io
import re
import sys
import time
from pathlib import Path

import oci

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentic_ocl import parse
from dashboards.agentic import NAME
from logsources.agentic_sources import source_registry

GROUP = "agentic-detection-test"
NO_RETRY = oci.retry.NoneRetryStrategy()


class HarnessStop(RuntimeError):
    """Stop with a report-safe message that cannot contain provider data."""


def pages(call, *args, **kwargs):
    page = None
    seen = set()
    while True:
        response = call(*args, **kwargs, **({"page": page} if page else {}))
        data = response.data
        yield from data if isinstance(data, list) else data.items
        page = response.headers.get("opc-next-page")
        if not page:
            return
        if page in seen:
            raise HarnessStop("Provider returned a repeated inventory page.")
        seen.add(page)


def record(inventory, kind, name, status):
    inventory.append({"type": kind, "display_name": name, "status": status})


def unique(display_name, resources):
    matches = [row for row in resources if row.display_name == display_name]
    if len(matches) > 1:
        raise HarnessStop("A resource display name is ambiguous in the selected scope.")
    return matches[0] if matches else None


def ensure(kind, name, existing, create, inventory):
    if not name.startswith("agentic-"):
        raise ValueError("Create-only test resource names require the agentic- prefix")
    found = unique(name, existing)
    if found is not None:
        record(inventory, kind, name, "reused")
        return found
    created = create()
    record(inventory, kind, name, "created")
    return created


def search_fields(tree):
    if tree[0] == "compare":
        return {tree[1]}
    fields = set()
    for child in tree[1:]:
        fields.update(search_fields(child))
    return fields


def source_requirements(compiled, samples):
    requirements = {case.source: {"time"} for case in samples}
    for _, rule in compiled:
        fields = search_fields(parse(rule["query"])) - {"Log Source"}
        for name in set(rule["logsource"]["candidates"]) & requirements.keys():
            available = {field for field, _, _ in source_registry()[name].fields}
            requirements[name].update(fields & available)
    return requirements


def check_sources(client, namespace, compartment, names, requirements, inventory):
    """Check all reused parser contracts before any live fixture is written."""
    definitions = source_registry()
    existing = list(pages(client.list_sources, namespace, compartment, limit=1000, is_system="ALL"))
    missing = [name for name in sorted(names) if unique(name, existing) is None]
    if missing:
        raise HarnessStop("Missing compatible log sources: " + ", ".join(missing)
                          + ". Provision their repository parser contracts before the test.")
    fields = list(pages(client.list_fields, namespace, limit=1000))
    field_names = {field.name.casefold(): field.display_name for field in fields}
    types = {field.name.casefold(): field.data_type for field in fields}
    sources = {}
    seen_fields = set()
    for name in sorted(names):
        listed = unique(name, existing)
        binding = definitions[name]
        source = client.get_source(namespace, listed.name, compartment).data
        default_parsers = [parser for parser in source.parsers or [] if parser.is_default]
        if len(default_parsers) != 1 or default_parsers[0].name.casefold() != binding.parser.casefold():
            raise HarnessStop(f"Default parser for {name} differs from its repository contract.")
        parser = client.get_parser(namespace, default_parsers[0].name).data
        if parser.type.upper() != "JSON":
            raise HarnessStop(f"Default parser for {name} requires JSON bindings.")
        actual = {}
        for mapping in parser.field_maps or []:
            internal = (getattr(mapping.field, "name", None) or mapping.storage_field_name or "").casefold()
            for field in (field_names.get(internal), internal):
                if field:
                    actual.setdefault(field.casefold(), set()).add(mapping.structured_column_info)
        for display, path, _ in binding.fields:
            if display not in requirements[name]:
                continue
            if path not in actual.get(display.casefold(), set()):
                raise HarnessStop(f"Existing parser for {name} lacks the {display} binding.")
            if display in {"Event ID", "Azure Result Type"}:
                allowed = {types[field.name.casefold()].casefold() for field in fields
                           if field.display_name == display and field.data_type}
                if allowed != {"string"}:
                    raise HarnessStop(f"Existing field {display} must store a string.")
            if display not in seen_fields:
                record(inventory, "field", display, "reused")
                seen_fields.add(display)
        record(inventory, "parser", binding.parser_display, "reused")
        record(inventory, "log source", name, "reused")
        sources[name] = source.name
    return sources


def log_group(client, namespace, compartment, inventory):
    found = list(pages(client.list_log_analytics_log_groups, namespace, compartment, display_name=GROUP))
    details = oci.log_analytics.models.CreateLogAnalyticsLogGroupDetails(
        display_name=GROUP, description="Synthetic agentic detection test logs", compartment_id=compartment,
    )
    return ensure("log group", GROUP, found,
                  lambda: client.create_log_analytics_log_group(namespace, details, retry_strategy=NO_RETRY).data,
                  inventory)


def model(model_class, payload, omit=()):
    return model_class(**{key: payload[alias] for key, alias in model_class().attribute_map.items()
                          if alias in payload and alias not in omit})


def dashboard(client, compartment, inventory):
    from deploy_dashboard import build_dashboard_json, build_scope_filters, load_query_info
    from dashboards.catalog import DASHBOARDS

    models = oci.management_dashboard.models
    declared = DASHBOARDS[NAME]
    widgets = declared["widgets"]
    payload = build_dashboard_json(
        "agentic-dashboard-test", NAME, declared["description"], widgets,
        [load_query_info(widget["query_file"]) for widget in widgets],
    )
    payload["compartmentId"] = compartment
    for parameter in payload["parametersConfig"]:
        if parameter["paramType"] == "LogAnalyticsLogGroupCompartment":
            parameter["defaultValue"] = compartment
    existing_dashboards = list(pages(client.list_management_dashboards, compartment))
    existing_searches = list(pages(client.list_management_saved_searches, compartment))
    search_ids = {}
    for search in payload["savedSearches"]:
        name = search["displayName"]
        search["compartmentId"] = compartment
        search["uiConfig"]["scopeFilters"] = build_scope_filters(compartment)
        details = model(models.CreateManagementSavedSearchDetails, search, omit=("id",))
        result = ensure("saved search", name, existing_searches,
                        lambda: client.create_management_saved_search(details, retry_strategy=NO_RETRY).data,
                        inventory)
        search_ids[search["id"]] = result.id
    details = model(models.CreateManagementDashboardDetails, payload, omit=("dashboardId", "tiles"))
    details.tiles = [
        model(models.ManagementDashboardTileDetails, {**tile, "savedSearchId": search_ids[tile["savedSearchId"]]})
        for tile in payload["tiles"]
    ]
    return ensure("dashboard", NAME, existing_dashboards,
                  lambda: client.create_management_dashboard(details, retry_strategy=NO_RETRY).data, inventory)


def upload(client, namespace, log_group_id, sources, batches, run, inventory):
    submitted = {}
    for index, (source, body) in enumerate(batches.items(), 1):
        name = f"agentic-{run}-{index:02d}"
        filename = f"{name}.ndjson"
        response = client.upload_log_file(
            namespace_name=namespace, log_source_name=sources[source], filename=filename,
            opc_meta_loggrpid=log_group_id, upload_log_file_body=io.BytesIO(body.encode("utf-8")),
            upload_name=name, content_type="application/octet-stream", char_encoding="UTF-8",
            retry_strategy=NO_RETRY,
        )
        submitted[filename] = response.data.reference
        record(inventory, "upload", filename, "created")
    return submitted


def wait_for_upload(client, namespace, uploads, visible, timeout):
    deadline = time.monotonic() + timeout
    pending = dict(uploads)
    while time.monotonic() < deadline:
        for filename, reference in list(pending.items()):
            for row in pages(client.list_upload_files, namespace, reference, retry_strategy=NO_RETRY):
                if row.name == filename:
                    if row.status == "FAILED":
                        raise HarnessStop("A synthetic upload failed parsing or ingestion.")
                    if row.status == "SUCCESSFUL":
                        del pending[filename]
                        break
        if not pending and visible():
            return
        time.sleep(min(5, max(0, deadline - time.monotonic())))
    raise HarnessStop("Timed out waiting for uploaded marker records to become searchable.")


def query_hits(client, namespace, compartment, query, marker, start, end, control=None, source=None, *, max_count=100):
    if not re.fullmatch(r"agentic-[a-zA-Z0-9-]+", marker):
        raise ValueError("Unexpected synthetic run marker")
    if control not in {None, "positive", "negative"}:
        raise ValueError("Unexpected synthetic control")
    pattern = marker + ("-*-" + control if control else "-*")
    marker_filter = f"""'Original Log Content' like '*"agentic_case": "{pattern}"*'"""
    scope = f"'Log Group' = '{GROUP}' and {marker_filter}"
    if source is not None:
        if source not in source_registry():
            raise ValueError("Unexpected synthetic source")
        scope += f" and 'Log Source' = '{source}'"
    details = oci.log_analytics.models.QueryDetails(
        compartment_id=compartment, compartment_id_in_subtree=False,
        query_string=f"{scope} and ({query})" if query else scope, sub_system="LOG",
        time_filter=oci.log_analytics.models.TimeRange(time_start=start, time_end=end, time_zone="UTC"),
        max_total_count=max_count, should_include_total_count=True,
    )
    result = client.query(namespace_name=namespace, query_details=details, retry_strategy=NO_RETRY).data
    return result.total_count if result.total_count is not None else len(result.items or [])

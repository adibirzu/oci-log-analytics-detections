"""Bounded OCI operations for the operator-run agentic live test."""

import io
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path

import oci

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentic_ocl import unquote
from dashboards.agentic import load_agentic_dashboard
from logsources.agentic_sources import source_registry
from logsources.builders import build_parser_details, build_source_details
from logsources.field_helpers import field_data_type_for

GROUP = "agentic-detection-test"
NO_RETRY = oci.retry.NoneRetryStrategy()
LA_MODELS = oci.log_analytics.models
PROVIDER_ERRORS = (oci.exceptions.ServiceError, oci.exceptions.RequestException, TimeoutError)


class HarnessStop(RuntimeError):
    """Stop with a report-safe message that cannot contain provider data."""


def pages(call, *args, **kwargs):
    page = None
    seen = set()
    while True:
        response = call(*args, retry_strategy=NO_RETRY, **kwargs, **({"page": page} if page else {}))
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


def clone(name):
    return name if name.startswith("agentic-") else "agentic-" + name


def require_clone(*names):
    if not all(name.startswith("agentic-") for name in names):
        raise HarnessStop("Create-only resource names require the agentic- prefix.")


def exact(kind, name, resources):
    matches = [row for row in resources if row.display_name.casefold() == name.casefold()]
    if len(matches) > 1:
        raise HarnessStop(f"The {kind} name {name} is ambiguous.")
    return matches[0] if matches else None


def absent_on_404(call, *args):
    try:
        return call(*args, retry_strategy=NO_RETRY).data
    except oci.exceptions.ServiceError as exc:
        if exc.status != 404:
            raise
        return None


def check_equal(kind, name, actual, desired, equal):
    if not equal(actual, desired):
        raise HarnessStop(f"The existing {kind} {name} differs from its test definition.")


def ensure_named(kind, desired, listed, read, create, equal, inventory, provision):
    require_clone(desired.name, desired.display_name)
    actual = read()
    if actual is not None:
        if listed is not None and listed.name != actual.name:
            raise HarnessStop(f"The {kind} name {desired.display_name} is ambiguous.")
        check_equal(kind, desired.display_name, actual, desired, equal)
        record(inventory, kind, desired.display_name, "reused")
        return
    if listed is not None:
        raise HarnessStop(f"The existing {kind} {desired.display_name} occupies its clone display name.")
    if not provision:
        raise HarnessStop(f"The {kind} {desired.display_name} is missing. Use --provision-clones.")
    create(desired)
    record(inventory, kind, desired.display_name, "created")


def selected_equal(actual, desired, *, omit=()):
    for key in desired.attribute_map:
        if key in omit:
            continue
        value = oci.util.to_dict(getattr(desired, key))
        existing = oci.util.to_dict(getattr(actual, key, None))
        if existing == value:
            continue
        defaults = (None, {}, [])
        if existing not in defaults or value not in defaults:
            return False
    return True


def parser_equal(actual, desired):
    def mappings(parser):
        return Counter(
            (m.parser_field_sequence, m.parser_field_name, m.storage_field_name,
             m.structured_column_info, m.field.name if m.field else m.storage_field_name)
            for m in parser.field_maps or []
        )

    return (
        not getattr(actual, "is_user_deleted", False)
        and not getattr(actual, "parser_filter", None)
        and not getattr(actual, "mapped_parsers", None)
        and not any(m.actions or m.parser_field_expression or m.parser_field_integrator_name
                    for m in actual.field_maps or [])
        and selected_equal(actual, desired, omit=("edit_version", "log_type_test_request_version", "field_maps"))
        and mappings(actual) == mappings(desired)
    )


def source_equal(actual, desired):
    def parsers(source):
        return [(p.name, p.is_default) for p in source.parsers or []]

    def entities(source):
        return [(e.entity_type, e.entity_type_category, e.entity_type_display_name)
                for e in source.entity_types or []]

    return (
        getattr(actual, "lifecycle_state", "ACTIVE") in {None, "ACTIVE"}
        and not getattr(actual, "is_auto_association_enabled", False)
        and not getattr(actual, "oob_parsers", None)
        and (not actual.user_parsers or {p.name for p in actual.user_parsers} == {p.name for p in desired.parsers})
        and selected_equal(actual, desired, omit=(
            "edit_version", "source_id", "rule_id", "parsers", "entity_types", "user_parsers", "oob_parsers",
        ))
        and parsers(actual) == parsers(desired)
        and entities(actual) == entities(desired)
    )


def resolve_fields(client, namespace, definitions, inventory, provision):
    fields = list(pages(client.list_fields, namespace, limit=1000))
    wanted = sorted({field for definition in definitions for field, _, _ in definition.fields})
    selected = {}
    missing = {}
    for name in wanted:
        builtin = name in {"msg", "time"}
        expected = "Time" if name == "time" else field_data_type_for(name)
        field = (
            next((item for item in fields if item.name.casefold() == name), None)
            if builtin else exact("field", name, fields)
        )
        if field is None and not builtin:
            field = exact("field", clone(name), fields)
            if field is not None and (
                field.display_name != clone(name) or getattr(field, "is_multi_valued", None) is not False
            ):
                raise HarnessStop(f"The existing field {clone(name)} differs from its test definition.")
        if field is not None:
            if not field.data_type or field.data_type.casefold() != expected.casefold():
                raise HarnessStop(f"The existing field {name} has a conflicting data type. Expected {expected}.")
            selected[name] = field
            display = {"msg": "Message", "time": "Time"}.get(name, name)
            record(inventory, "field", clone(name) if field.display_name == clone(name) else display, "reused")
        elif builtin or not provision:
            raise HarnessStop(f"The required field {name} is missing from the clone bindings.")
        else:
            missing[name] = expected

    for name, data_type in missing.items():
        display = clone(name)
        require_clone(display)
        # The SDK documents that omitting the internal name requests a new field.
        details = LA_MODELS.UpsertLogAnalyticsFieldDetails(
            display_name=display, data_type=data_type, is_multi_valued=False,
        )
        field = client.upsert_field(namespace, details, retry_strategy=NO_RETRY).data
        record(inventory, "field", display, "created")
        if field.display_name != display or not field.name or not field.data_type or (
            field.data_type.casefold() != data_type.casefold()
        ):
            raise HarnessStop(f"The provider did not return the expected field definition for {display}.")
        selected[name] = field

    aliases = {
        name: clone(name) for name, field in selected.items()
        if field.display_name == clone(name)
    }
    return {name: field.name for name, field in selected.items()}, aliases


def clone_sources(client, namespace, compartment, names, inventory, *, provision):
    registry = source_registry()
    definitions = [registry[name] for name in sorted(names)]
    field_map, aliases = resolve_fields(client, namespace, definitions, inventory, provision)
    sources = {}
    for spec in definitions:
        parser = build_parser_details(
            clone(spec.parser), clone(spec.parser_display), spec.description, spec.fields, field_map, spec.sample,
        )
        listed = exact("parser", parser.display_name, pages(
            client.list_parsers, namespace, parser_display_text=parser.display_name, is_system="ALL",
        ))
        ensure_named(
            "parser", parser, listed, lambda: absent_on_404(client.get_parser, namespace, parser.name),
            lambda details: client.upsert_parser(namespace, details, retry_strategy=NO_RETRY),
            parser_equal, inventory, provision,
        )
        source = build_source_details(clone(spec.internal), clone(spec.display), spec.description, parser.name)
        listed = exact("log source", source.display_name, pages(
            client.list_sources, namespace, compartment, source_display_text=source.display_name,
            is_system="ALL", lifecycle_state="ALL",
        ))
        ensure_named(
            "log source", source, listed,
            lambda: absent_on_404(client.get_source, namespace, source.name, compartment),
            lambda details: client.upsert_source(namespace, details, retry_strategy=NO_RETRY),
            source_equal, inventory, provision,
        )
        sources[spec.display] = source.name
    return sources, aliases


def log_group(client, namespace, compartment, inventory):
    found = exact("log group", GROUP, pages(
        client.list_log_analytics_log_groups, namespace, compartment, display_name=GROUP,
    ))
    if found is not None:
        if found.display_name != GROUP or getattr(found, "compartment_id", compartment) != compartment:
            raise HarnessStop("The existing test log group differs from its scoped name.")
        record(inventory, "log group", GROUP, "reused")
        return found
    require_clone(GROUP)
    details = LA_MODELS.CreateLogAnalyticsLogGroupDetails(
        display_name=GROUP, description="Synthetic agentic detection test logs", compartment_id=compartment,
    )
    created = client.create_log_analytics_log_group(namespace, details, retry_strategy=NO_RETRY).data
    record(inventory, "log group", GROUP, "created")
    return created


OCL_TOKEN = re.compile(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|>=|<=|!=|[(),|=<>]|[^\s'"+(),|=<>!]+|\S""")
COMPARATORS = {"=", "!=", "<", ">", "<=", ">=", "like", "matches", "in", "is"}
SOURCE_CLAUSE = "A Log Source clause cannot be rewritten unambiguously."


def quote(value):
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def rewrite_query(query, field_aliases, *, expected_sources=None):
    """Rewrite exact source operands and any clone field references in compiled OCL."""
    matches = list(OCL_TOKEN.finditer(query))
    tokens = [match[0] for match in matches]
    originals = source_registry()
    rhs = {i + 1 for i, token in enumerate(tokens) if token.lower() in COMPARATORS}
    source_slots = {}
    for i, token in enumerate(tokens):
        if i in rhs or token not in {"'Log Source'", '"Log Source"'}:
            continue
        if token == "'Log Source'" and tokens[i - 1:i] == ["by"] and "stats" in tokens[:i]:
            continue
        if token != "'Log Source'" or tokens[i + 1:i + 2] != ["="] or i + 2 >= len(tokens):
            raise HarnessStop(SOURCE_CLAUSE)
        value = tokens[i + 2]
        following = tokens[i + 3:i + 4]
        if (not value.startswith("'") or unquote(value) not in originals
                or following and following[0] not in {"and", "or", ")", "|", ","}):
            raise HarnessStop(SOURCE_CLAUSE)
        source_slots[i + 2] = unquote(value)
    if not source_slots or expected_sources is not None and set(source_slots.values()) != set(expected_sources):
        raise HarnessStop(SOURCE_CLAUSE)

    chunks = []
    end = rewritten_sources = 0
    in_group = False
    for i, match in enumerate(matches):
        token = match[0]
        if token == "|":
            in_group = False
        elif token == "by":
            in_group = True
        if i in source_slots:
            replacement = quote(clone(source_slots[i]))
            rewritten_sources += 1
        elif i not in rhs and (
            in_group or i + 1 < len(tokens) and tokens[i + 1].lower() in COMPARATORS
        ) and unquote(token) in field_aliases:
            replacement = quote(field_aliases[unquote(token)])
        else:
            continue
        chunks.extend((query[end:match.start()], replacement))
        end = match.end()
    if rewritten_sources != len(source_slots):
        raise HarnessStop(SOURCE_CLAUSE)
    return "".join(chunks) + query[end:]


def scoped_query(query, filters):
    if query is None:
        return filters
    pipe = next((token.start() for token in OCL_TOKEN.finditer(query) if token[0] == "|"), len(query))
    return f"{filters} and ({query[:pipe].strip()})" + (" " + query[pipe:] if pipe < len(query) else "")


def provider_message(exc):
    # Provider text and service codes can contain arbitrary input. Classify them without echoing either.
    if isinstance(exc, oci.exceptions.ServiceError):
        status = exc.status if type(exc.status) is int and 100 <= exc.status <= 599 else None
        if oversized(exc):
            return "Provider rejected the query or saved search size." + (f" HTTP {status}." if status else "")
        return f"Provider returned HTTP {status}." if status else "Provider rejected the request."
    return "Provider request timed out or failed in transport."


def oversized(exc):
    if not isinstance(exc, oci.exceptions.ServiceError):
        return False
    if exc.status in {413, 414}:
        return True
    if exc.status not in {400, 422}:
        return False
    message = str(exc.message).lower()
    request = r"\b(?:query|request|payload|saved search)\b"
    size = r"\b(?:length|size|bytes|characters)\b"
    return bool(re.search(
        rf"{request}.{{0,40}}\btoo (?:long|large)\b"
        rf"|{request}.{{0,40}}{size}.{{0,40}}(?:exceed|maximum|limit)"
        rf"|{request}.{{0,40}}(?:exceed|maximum|limit).{{0,40}}{size}",
        message,
    ))


def model(model_class, payload, omit=()):
    return model_class(**{key: payload[alias] for key, alias in model_class().attribute_map.items()
                          if alias in payload and alias not in omit})


def dashboard_searches(queries_dir, field_aliases):
    dashboards = load_agentic_dashboard(queries_dir)
    if not dashboards:
        raise HarnessStop("No agentic dashboard searches are available.")
    return {
        name: [
            (widget, info | {"query": rewrite_query(info["query"], field_aliases)})
            for widget in config["widgets"]
            for info in [json.loads((queries_dir / widget["query_file"]).read_text())]
        ]
        for name, config in dashboards.items()
    }


def dashboard(client, compartment, searches, skip, inventory, *, name):
    from deploy_dashboard import build_dashboard_json, build_scope_filters
    from dashboards.agentic import DESCRIPTION

    models = oci.management_dashboard.models
    display_name = f"{name} (adidemo test)"
    require_clone(display_name)

    def payload_for(entries):
        return build_dashboard_json(
            "agentic-dashboard-test", display_name, DESCRIPTION,
            [widget for widget, _ in entries], [info for _, info in entries], compartment_id=compartment,
        )

    unscoped = [(widget, info | {"query": scoped_query(info["query"], f"'Log Group' = {quote(GROUP)}")})
                for widget, info in searches]
    payload = payload_for(unscoped)
    existing_searches = list(pages(client.list_management_saved_searches, compartment))
    existing_dashboards = list(pages(client.list_management_dashboards, compartment))
    listed_dashboard = exact("dashboard", display_name, existing_dashboards)
    search_ids = {}
    to_create = []
    for search in payload["savedSearches"]:
        name = search["displayName"]
        require_clone(name)
        scope = build_scope_filters(compartment)
        scope["LogGroup"]["flags"]["IncludeSubCompartments"] = False
        scope["filters"][0]["flags"]["IncludeSubCompartments"] = False
        search["uiConfig"]["scopeFilters"] = scope
        details = model(models.CreateManagementSavedSearchDetails, search, omit=("id",))
        listed = exact("saved search", name, existing_searches)
        if listed is not None:
            actual = client.get_management_saved_search(listed.id, retry_strategy=NO_RETRY).data
            check_equal("saved search", name, actual, details,
                        lambda a, d: selected_equal(a, d, omit=("id",)))
            if name not in skip:
                search_ids[search["id"]] = listed.id
                record(inventory, "saved search", name, "reused")
        elif name not in skip:
            to_create.append((search["id"], details))
        if name in skip:
            record(inventory, "saved search", name, "skipped")

    def dashboard_details():
        included = [(widget, info) for widget, info in unscoped if widget["title"] not in skip]
        payload = payload_for(included)
        details = model(models.CreateManagementDashboardDetails, payload, omit=("dashboardId", "tiles"))
        details.tiles = [
            model(models.ManagementDashboardTileDetails, {**tile, "savedSearchId": search_ids[tile["savedSearchId"]]})
            for tile in payload["tiles"]
        ]
        return details

    actual_dashboard = None
    if listed_dashboard is not None:
        actual_dashboard = client.get_management_dashboard(listed_dashboard.id, retry_strategy=NO_RETRY).data
        header = model(models.CreateManagementDashboardDetails, payload, omit=("dashboardId", "tiles"))
        check_equal("dashboard", display_name, actual_dashboard, header,
                    lambda a, d: selected_equal(a, d, omit=("dashboard_id", "tiles")))

    for search_id, details in to_create:
        try:
            created = client.create_management_saved_search(details, retry_strategy=NO_RETRY).data
        except oci.exceptions.ServiceError as exc:
            if not oversized(exc):
                raise
            skip[details.display_name] = provider_message(exc)
            record(inventory, "saved search", details.display_name, "skipped")
            continue
        search_ids[search_id] = created.id
        record(inventory, "saved search", details.display_name, "created")
    details = dashboard_details()
    if actual_dashboard is not None:
        check_equal("dashboard", display_name, actual_dashboard, details,
                    lambda a, d: selected_equal(a, d, omit=("dashboard_id",)))
        record(inventory, "dashboard", display_name, "reused")
    else:
        client.create_management_dashboard(details, retry_strategy=NO_RETRY)
        record(inventory, "dashboard", display_name, "created")


def upload(client, namespace, log_group_id, sources, batches, run, inventory):
    uploads = []
    for index, (source, body) in enumerate(batches.items(), 1):
        name = f"agentic-{run}-{index:02d}"
        filename = f"{name}.ndjson"
        source_name = sources[source]
        require_clone(source_name, name, filename)
        if any(row.name == name for row in pages(client.list_uploads, namespace, name=name)):
            raise HarnessStop("A synthetic upload container already exists for this run.")
        uploads.append((source_name, name, filename, body))

    submitted = {}
    for source_name, name, filename, body in uploads:
        response = client.upload_log_file(
            namespace_name=namespace, log_source_name=source_name, filename=filename,
            opc_meta_loggrpid=log_group_id, upload_log_file_body=io.BytesIO(body),
            upload_name=name, content_type="application/octet-stream", char_encoding="UTF-8",
            retry_strategy=NO_RETRY,
        )
        record(inventory, "upload", filename, "created")
        submitted[filename] = response.data.reference
    return submitted


def wait_for_upload(client, namespace, uploads, visible, timeout):
    deadline = time.monotonic() + timeout
    pending = dict(uploads)
    while time.monotonic() < deadline:
        for filename, reference in list(pending.items()):
            for row in pages(client.list_upload_files, namespace, reference):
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


def query_hits(client, namespace, compartment, query, marker, start, end, source=None, *,
               case_marker=None, max_count=100, check_only=False):
    if not re.fullmatch(r"agentic-[a-zA-Z0-9-]+", marker):
        raise ValueError("Unexpected synthetic run marker")
    if case_marker is not None and not re.fullmatch(re.escape(marker) + r"-\d+-(positive|negative)", case_marker):
        raise ValueError("Unexpected synthetic control marker")
    pattern = case_marker or marker + "-*"
    marker_filter = f"""'Original Log Content' like '*"agentic_case": "{pattern}"*'"""
    scope = f"'Log Group' = {quote(GROUP)} and {marker_filter}"
    if source is not None:
        if source not in source_registry():
            raise ValueError("Unexpected synthetic source")
        scope += f" and 'Log Source' = {quote(clone(source))}"
    details = LA_MODELS.QueryDetails(
        compartment_id=compartment, compartment_id_in_subtree=False,
        query_string=scoped_query(query, scope), sub_system="LOG", should_run_async=False,
        time_filter=LA_MODELS.TimeRange(time_start=start, time_end=end, time_zone="UTC"),
        max_total_count=max_count, should_include_total_count=not check_only,
    )
    result = client.query(namespace_name=namespace, query_details=details, limit=1, retry_strategy=NO_RETRY).data
    if check_only:
        return None
    if result.total_count is None:
        raise HarnessStop("Provider did not return a total count for the bounded search.")
    return result.total_count

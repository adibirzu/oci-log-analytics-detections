"""Build OCI payloads from repository log source and parser definitions."""

import json

from oci.log_analytics import models


def build_parser_details(name, display_name, description, mappings, field_map, example):
    field_maps = []
    for field, json_path, sequence in mappings:
        internal = field_map[field]
        field_maps.append(models.LogAnalyticsParserField(
            field=models.LogAnalyticsField(name=internal),
            parser_field_name=internal,
            parser_field_sequence=sequence,
            storage_field_name=internal,
            structured_column_info=json_path,
        ))
    content = json.dumps(example, indent=2)
    return models.UpsertLogAnalyticsParserDetails(
        name=name, display_name=display_name, description=description,
        type="JSON", language="en_US", encoding="UTF-8", is_default=True,
        is_single_line_content=False, is_system=False, header_content="$:0",
        content=content, example_content=content, field_maps=field_maps,
    )


def build_source_details(name, display_name, description, parser):
    return models.UpsertLogAnalyticsSourceDetails(
        name=name, display_name=display_name, description=description,
        type_name="os_file", is_for_cloud=False, is_system=False,
        parsers=[models.LogAnalyticsParser(name=parser, is_default=True)],
        entity_types=[models.LogAnalyticsSourceEntityType(
            entity_type="oci_generic_resource", entity_type_category="Undefined",
            entity_type_display_name="OCI Generic Resource",
        )],
    )

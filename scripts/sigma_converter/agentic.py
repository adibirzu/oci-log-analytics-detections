"""Source selection and event-family constraints for the agentic Sigma surface."""

import re

WINDOWS_EVENTS = {"process_creation": "1", "file_event": "11", "dns_query": "22", "registry_set": "13"}
LINUX_EVENTS = {"process_creation", "file_event", "dns_query"}
# Only custom parser bindings with a locally defined JSON contract are eligible.
ENDPOINT = {"SOC Windows Sysmon Logs": "windows", "SOC Linux Syslog Logs": "linux"}


def agentic_source_key(source):
    kind = source.get("category") or source.get("service", "")
    return "_".join(part for part in ("agentic", source.get("product"), kind) if part)


def agentic_fields(field_map):
    return {**field_map, **getattr(field_map, "agentic_aliases", {})}


class FieldMappings(dict):
    def __init__(self, base, agentic_aliases):
        super().__init__(base)
        self.agentic_aliases = agentic_aliases


def required_fields(detection, field_map):
    return {
        str(field_map[key.split("|", 1)[0]]).strip("'")
        for name, selection in detection.items() if name not in {"condition", "timeframe"}
        for row in (selection if isinstance(selection, list) else [selection]) if isinstance(row, dict)
        for key in row if key.split("|", 1)[0] in field_map
    }


def agentic_sources(candidates, detection, field_map):
    from logsources.agentic_sources import source_registry

    required = required_fields(detection, field_map)
    definitions = source_registry()
    return [source for source in candidates if source in definitions and required <= {
        field for field, _, _ in definitions[source].fields
    }]


def source_predicate(source, category):
    base = f"'Log Source' = '{source}'"
    if ENDPOINT.get(source) == "windows" and category in WINDOWS_EVENTS:
        return f"({base} and 'Event ID' = '{WINDOWS_EVENTS[category]}')"
    if ENDPOINT.get(source) == "linux" and category in LINUX_EVENTS:
        return f"({base} and 'Event Type' = '{category}')"
    return base


def agentic_metadata(rule):
    for reference in rule.get("references", ()):
        match = re.fullmatch(
            r"https://github\.com/ThreatDefence/agentic-attack-detections/blob/[0-9a-f]{40}/"
            r"(?:frameworks/([^/]+)|(general|behaviors))/sigma/.+\.yml", reference,
        )
        if match:
            source = rule["logsource"]
            return {"framework": match[1] or match[2], "category": source.get("category") or source["service"]}
    return None

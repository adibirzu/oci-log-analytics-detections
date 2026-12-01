"""Convert Sigma YAML rules to OCI Log Analytics Query Language JSON."""

import yaml
import os
import json
import re
import sys
import fnmatch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from query_artifacts import GENERATED_QUERY_ARTIFACT_FILENAMES  # noqa: E402
from sigma_converter.agentic import (
    FieldMappings, agentic_fields, agentic_metadata, agentic_source_key, agentic_sources, source_predicate,
)
from sigma_converter.modifiers import modifier_error, string_pattern, windash_values
from sigma_converter.maintenance import (  # noqa: E402
    print_stats as _print_stats,
    query_syntax_issues,
    refresh_catalogs,
    sweep_stale_duplicates,
    validate_queries as _validate_queries,
)

CONFIG_PATH = 'config/sigma_oci_mapping.yaml'
RULES_DIR = 'rules'
OUTPUT_DIR = 'queries'
EXCLUDED_QUERY_FILENAMES = GENERATED_QUERY_ARTIFACT_FILENAMES
NON_PRESERVED_GENERATED_FIELDS = {'logsource_fallback', 'requires_aggregation'}

# ─── STIG severity mapping ──────────────────────────────────────

LEVEL_TO_STIG_CAT = {
    'critical': 'CAT I',
    'high': 'CAT I',
    'medium': 'CAT II',
    'low': 'CAT III',
    'informational': 'CAT III',
}


def load_config():
    if not os.path.exists(CONFIG_PATH):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        config_path = os.path.join(base_dir, CONFIG_PATH)
        if not os.path.exists(config_path):
            return {}, {}
    else:
        config_path = CONFIG_PATH

    with open(config_path, 'r') as f:
        config = yaml.safe_load(f)
    return FieldMappings(config.get('field_mappings', {}), config.get('agentic_field_mappings', {})), config.get('logsource_mappings', {})


def _strip_outer_single_quotes(value):
    """Normalize config values that may already include surrounding single quotes."""
    if isinstance(value, str) and len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1]
    return value


# OCI Log Analytics fields that store integer-looking values as STRINGS.
# Sigma rules express these as plain integers (``EventID: 4625``); the converter
# must quote them so the parser doesn't reject the comparison with
# ``Invalid string value for the field 'Event ID': 4625``.
#
# DO NOT include numeric LONG fields (``Source Port``, ``Destination Port``,
# ``Bytes Sent``, etc.) — those need an unquoted integer literal, and quoting
# them produces ``Invalid long value for the field 'Destination Port': '443'``.
_STRING_TYPED_OCI_FIELDS = frozenset({
    "'Event ID'",
    "'Logon Type'",
    "'Response Code'",
    "'Backend Status Code'",
    "'HTTP Status Code'",
    "'Status Code'",
    "'Risk Score'",
    "'Azure Result Type'",
})


def _format_eq_value(oci_field, value):
    """Format the right-hand side of a SEARCH ``=`` comparison.

    Quotes integer values destined for known string-typed OCI fields so the
    parser accepts them — Sigma sources express Event IDs, Logon Types, etc.
    as bare integers, but OCI Log Analytics stores them as strings.
    """
    if isinstance(value, str):
        return f"'{_escape_like_value(value)}'"
    if isinstance(value, (int, float)):
        if oci_field in _STRING_TYPED_OCI_FIELDS:
            return f"'{value}'"
        return str(value)
    return f"'{value}'"


def _escape_like_value(value):
    """Escape special characters in string literal values for OCL.

    OCL interprets ``\\r``, ``\\n``, ``\\t`` etc. as escape sequences inside
    strings, and a literal single quote terminates the string. Both must be
    escaped so the generated ``like '...'`` clauses parse correctly:

      * Double backslashes so ``\\r`` stays a literal two-character sequence.
      * Backslash-escape single quotes so embedded ``'`` (e.g. SQL injection
        payloads like ``' OR 1=1``) doesn't close the literal early —
        unescaped quotes leave a bare ``OR 1=1*'`` orphan that the parser
        rejects with ``Unexpected input for SEARCH: =``.
    """
    if isinstance(value, str):
        return value.replace('\\', '\\\\').replace("'", "\\'")
    return value


def _is_pipe_name_field(key_base, oci_field):
    """Return True when the Sigma field maps to a named-pipe field."""
    normalized_key = str(key_base).replace('_', '').replace(' ', '').lower()
    normalized_oci = str(oci_field).strip("'").replace('_', '').replace(' ', '').lower()
    return normalized_key == 'pipename' or normalized_oci == 'pipename'


def _keyword_text_search(value, *, sigma_escapes=False):
    """Match Sigma keywords in raw-message fields."""
    operator, pattern = string_pattern(value, 'contains') if sigma_escapes and isinstance(value, str) else ('like', f'*{value}*')
    escaped = _escape_like_value(pattern)
    return f"('Original Log Content' {operator} '{escaped}' or msg {operator} '{escaped}')"


def _join_clauses(clauses, require_all=False):
    connector = ' and ' if require_all else ' or '
    if not clauses:
        return ""
    if len(clauses) == 1:
        return clauses[0]
    return f"({connector.join(clauses)})"


def _modifier_tokens(modifier):
    if modifier is None:
        return []
    return [token.strip().lower() for token in modifier.split('|')]


def _bool_modifier_value(value):
    if isinstance(value, str):
        return value.strip().lower() not in {'false', '0', 'no'}
    return bool(value)


def slugify_title(title):
    """Create a filesystem-safe JSON filename stem from a rule title."""
    safe_title = title.replace(' ', '_').replace(':', '').lower()
    return re.sub(r'[^a-z0-9_\-]', '', safe_title)


def iter_query_files(output_root):
    """Yield all query JSON files beneath the output root, excluding catalogs."""
    for path in sorted(Path(output_root).rglob('*.json')):
        if path.name in EXCLUDED_QUERY_FILENAMES:
            continue
        yield path


def _load_dashboard_referenced_paths():
    """Return relative ``queries/...`` paths referenced by deploy_dashboard.py.

    These paths are the canonical ones for any sigma_id that has multiple
    generated query files on disk — overwriting them would break dashboard
    deployment, so the converter must keep regenerating into them.
    """
    deploy_path = Path(__file__).resolve().parent / 'deploy_dashboard.py'
    if not deploy_path.exists():
        return set()
    try:
        text = deploy_path.read_text()
    except OSError:
        return set()
    return set(re.findall(r'"query_file"\s*:\s*"([^"]+)"', text))


def load_existing_query_index(output_root):
    """Index existing generated queries by sigma_id for stable path reuse.

    When multiple query files share a ``sigma_id`` (rule renames left orphans),
    prefer the path that ``deploy_dashboard.py`` references. Without this
    preference the converter sometimes picks an alphabetically-earlier orphan
    and the canonical dashboard widget loses its query file on the next run.
    """
    referenced = _load_dashboard_referenced_paths()
    index = {}
    for path in iter_query_files(output_root):
        try:
            with open(path) as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        sigma_id = data.get('sigma_id')
        if not sigma_id:
            continue
        rel = path.relative_to(output_root).as_posix()
        if sigma_id not in index:
            index[sigma_id] = rel
            continue
        # If the existing pick is dashboard-referenced and the new one isn't,
        # keep the existing pick. Otherwise prefer the dashboard-referenced one.
        existing_referenced = index[sigma_id] in referenced
        new_referenced = rel in referenced
        if new_referenced and not existing_referenced:
            index[sigma_id] = rel
    return index


def resolve_output_relative_path(rule_path, result, output_root, rules_root=None, existing_index=None):
    """Resolve the generated output path for a rule relative to the output root.

    Browser and agentic rules are routed to ``queries/apps`` and ``queries/agentic``.
    All other rules reuse an existing path when the same ``sigma_id`` is already
    present on disk; otherwise they fall back to a title-derived filename.
    """
    rule_path = Path(rule_path)
    if rules_root is None:
        base_dir = Path(__file__).resolve().parent.parent
        rules_root = base_dir / RULES_DIR
    else:
        rules_root = Path(rules_root)
    rel_rule = rule_path.relative_to(rules_root)

    if rel_rule.parts[0] == 'agentic':
        return f"agentic/{rel_rule.stem}.json"
    if len(rel_rule.parts) >= 2 and rel_rule.parts[0] == 'web' and rel_rule.parts[1] == 'browser_attacks':
        return f"apps/{rel_rule.stem}.json"

    sigma_id = result.get('sigma_id')
    if sigma_id and existing_index and sigma_id in existing_index:
        return existing_index[sigma_id]

    return f"{slugify_title(result['title'])}.json"


def _merge_unique(primary, secondary):
    """Return a de-duplicated list preserving the order of both inputs."""
    merged = []
    seen = set()
    for items in (primary or [], secondary or []):
        for item in items:
            if item in seen:
                continue
            merged.append(item)
            seen.add(item)
    return merged


def merge_preserved_fields(result, existing):
    """Preserve curated JSON metadata from an existing generated query file."""
    existing_query = existing.get('query', '')
    if '|' not in result.get('query', '') and '|' in existing_query:
        pipe_idx = existing_query.index('|')
        result['query'] = result['query'] + ' ' + existing_query[pipe_idx:].strip()

    if existing.get('atomic_red_team'):
        result['atomic_red_team'] = existing['atomic_red_team']

    if existing.get('tags'):
        result['tags'] = _merge_unique(result.get('tags', []), existing.get('tags', []))

    if existing.get('falsepositives') and not result.get('falsepositives'):
        result['falsepositives'] = existing['falsepositives']

    existing_mitre = existing.get('mitre_attack', {})
    if existing_mitre:
        result_mitre = result.setdefault('mitre_attack', {"tactics": [], "techniques": []})
        result_mitre['tactics'] = _merge_unique(
            result_mitre.get('tactics', []),
            existing_mitre.get('tactics', []),
        )
        result_mitre['techniques'] = _merge_unique(
            result_mitre.get('techniques', []),
            existing_mitre.get('techniques', []),
        )

    for key, value in existing.items():
        if key in result:
            continue
        if key in {
            'title',
            'description',
            'query',
            'sigma_id',
            'level',
            'logsource',
            'mitre_attack',
            *NON_PRESERVED_GENERATED_FIELDS,
        }:
            continue
        result[key] = value

    return result


def _existing_has_do_not_overwrite(output_path):
    """Read ``do_not_overwrite`` from an on-disk query file, if present.

    Lets curated query files protect themselves even when their Sigma source
    forgot the flag — once a JSON has ``do_not_overwrite: true`` set, the
    converter respects it on every subsequent run.
    """
    if not os.path.exists(output_path):
        return False
    try:
        with open(output_path) as fh:
            return bool(json.load(fh).get('do_not_overwrite'))
    except (OSError, json.JSONDecodeError):
        return False


def should_skip_existing_output(result, output_path):
    """Skip rewriting if either the Sigma rule OR the existing JSON marks the
    target as ``do_not_overwrite``. Reading the flag from disk preserves
    curated demo queries even when the Sigma source omits the opt-out.
    """
    if not os.path.exists(output_path):
        return False
    if bool(result.get('do_not_overwrite')):
        return True
    return _existing_has_do_not_overwrite(output_path)


def normalize_log_source_candidates(raw_value):
    """Convert a mapping value to an ordered list of log source display names."""
    if raw_value is None:
        return []

    if isinstance(raw_value, list):
        items = raw_value
    else:
        items = [raw_value]

    candidates = []
    for item in items:
        if not isinstance(item, str):
            continue
        normalized = _strip_outer_single_quotes(item.strip())
        if normalized and normalized not in candidates:
            candidates.append(normalized)
    return candidates


def build_log_source_filter(candidates):
    """Build an OCL filter for one or more candidate log sources."""
    if not candidates:
        return "'Log Source' = 'OCI Audit Logs'"
    if len(candidates) == 1:
        return f"'Log Source' = '{candidates[0]}'"
    parts = [f"'Log Source' = '{src}'" for src in candidates]
    return f"({' or '.join(parts)})"


def map_field(field_name, field_map):
    return field_map.get(field_name, field_name)


def parse_selection(selection, field_map, *, sigma_escapes=False):
    """Parse a single Sigma selection block into an OCL query fragment."""
    query_parts = []

    if isinstance(selection, (str, int, float)):
        return _keyword_text_search(selection, sigma_escapes=sigma_escapes)

    # Selection can be a list of maps (OR of ANDs)
    if isinstance(selection, list):
        list_parts = []
        for item in selection:
            parsed = parse_selection(item, field_map, sigma_escapes=sigma_escapes)
            if parsed:
                list_parts.append(f"({parsed})")
        return f"({' or '.join(list_parts)})" if list_parts else ""

    if not isinstance(selection, dict):
        return _keyword_text_search(str(selection), sigma_escapes=sigma_escapes)

    for key, value in selection.items():
        # Handle field modifiers (e.g., field|contains, field|endswith, field|contains|all)
        modifier = None
        key_base = key
        if '|' in key:
            parts = key.split('|')
            key_base = parts[0]
            modifier = '|'.join(parts[1:])

        oci_field = map_field(key_base, field_map)
        tokens = _modifier_tokens(modifier)
        if error := modifier_error(tokens):
            raise ValueError(error)
        require_all = 'all' in tokens
        operator = next((token for token in tokens if token not in {'all', 'windash'}), None)

        values = value if isinstance(value, list) else [value]
        if (sigma_escapes or 'windash' in tokens) and operator in {None, 'contains', 'startswith', 'endswith'}:
            groups = []
            for item in values:
                variants = windash_values(item) if 'windash' in tokens else [item]
                clauses = []
                for variant in variants:
                    if isinstance(variant, str):
                        comparison, pattern = string_pattern(variant, operator)
                        clauses.append(f"{oci_field} {comparison} '{_escape_like_value(pattern)}'")
                    elif variant is None:
                        clauses.append(f"not ({oci_field} like '*')")
                    else:
                        clauses.append(f"{oci_field} = {_format_eq_value(oci_field, variant)}")
                groups.append(_join_clauses(clauses))
            query_parts.append(_join_clauses(groups, require_all))
        elif operator == 'exists':
            clause = f"{oci_field} like '*'"
            query_parts.append(clause if _bool_modifier_value(value) else f"not ({clause})")
        elif operator in {'gt', 'gte', 'lt', 'lte'}:
            op = {'gt': '>', 'gte': '>=', 'lt': '<', 'lte': '<='}[operator]
            values = value if isinstance(value, list) else [value]
            clauses = [f"{oci_field} {op} {_format_eq_value(oci_field, item)}" for item in values]
            query_parts.append(_join_clauses(clauses, require_all))
        elif operator == 'contains':
            values = value if isinstance(value, list) else [value]
            clauses = [f"{oci_field} like '*{_escape_like_value(v)}*'" for v in values]
            query_parts.append(_join_clauses(clauses, require_all))
        elif operator == 'startswith':
            values = value if isinstance(value, list) else [value]
            clauses = [f"{oci_field} like '{_escape_like_value(v)}*'" for v in values]
            query_parts.append(_join_clauses(clauses, require_all))
        elif operator == 'endswith':
            values = value if isinstance(value, list) else [value]
            clauses = [f"{oci_field} like '*{_escape_like_value(v)}'" for v in values]
            query_parts.append(_join_clauses(clauses, require_all))
        elif operator == 're':
            # OCI Log Analytics uses ``matches`` for regex search, not the
            # SQL-style ``REGEX MATCH`` operator emitted by other Sigma
            # backends. See OCL grammar: ``<field> matches '<pattern>'``.
            values = value if isinstance(value, list) else [value]
            clauses = [f"{oci_field} matches '{_escape_like_value(v)}'" for v in values]
            query_parts.append(_join_clauses(clauses, require_all))
        elif _is_pipe_name_field(key_base, oci_field):
            if isinstance(value, list):
                or_parts = [
                    f"{oci_field} like '*{_escape_like_value(v)}*'"
                    if isinstance(v, str)
                    else f"{oci_field} = {v}"
                    for v in value
                ]
                query_parts.append(f"({' or '.join(or_parts)})")
            elif isinstance(value, str):
                query_parts.append(f"{oci_field} like '*{_escape_like_value(value)}*'")
            elif isinstance(value, (int, float)):
                query_parts.append(f"{oci_field} = {value}")
            elif value is None:
                query_parts.append(f"not ({oci_field} like '*')")
        else:
            if isinstance(value, (str, int, float)):
                query_parts.append(f"{oci_field} = {_format_eq_value(oci_field, value)}")
            elif isinstance(value, list):
                clauses = [
                    f"{oci_field} = {_format_eq_value(oci_field, v)}"
                    for v in value
                ]
                query_parts.append(_join_clauses(clauses, require_all))
            elif value is None:
                query_parts.append(f"not ({oci_field} like '*')")

    return " and ".join(query_parts)


def _expand_wildcard_selections(condition_str, detection):
    """Expand ``1 of sel*`` / ``all of filter*`` wildcards in condition strings.

    Returns the condition string with wildcard patterns replaced by explicit
    boolean combinations of matching detection keys.
    """
    detection_keys = [k for k in detection if k != 'condition']
    wildcard_re = re.compile(r'\b(1|all|\d+)\s+of\s+(\w+\*)')

    def _replace(m):
        quantifier = m.group(1)
        pattern = m.group(2)
        matching = [k for k in detection_keys if fnmatch.fnmatch(k, pattern)]
        if not matching:
            return m.group(0)  # leave as-is if nothing matches
        if quantifier == 'all':
            return '(' + ' and '.join(matching) + ')'
        else:
            # "1 of" or any numeric quantifier → OR (true if any match)
            return '(' + ' or '.join(matching) + ')'

    return wildcard_re.sub(_replace, condition_str)


def parse_condition(condition_str, detection, field_map, *, sigma_escapes=False):
    """Parse a Sigma condition string, replacing selection references with OCL.

    Handles patterns like:
      - selection
      - sel1 or sel2
      - sel1 and sel2
      - sel_target and sel_path
      - (sel1 or sel2) and sel3
      - not sel1
      - 1 of selection*
      - all of filter*
    """
    if not isinstance(condition_str, str):
        return ""

    # Expand wildcard selection references before tokenizing
    condition_str = _expand_wildcard_selections(condition_str, detection)

    # Tokenize: split on whitespace but preserve parentheses
    tokens = re.findall(r'\(|\)|[^\s()]+', condition_str)

    result_parts = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        lower = token.lower()
        if lower in ('and', 'or', 'not'):
            result_parts.append(lower)
        elif token in ('(', ')'):
            result_parts.append(token)
        elif token in detection and token != 'condition':
            result_parts.append(f"({parse_selection(detection[token], field_map, sigma_escapes=sigma_escapes)})")
        else:
            # Skip leftover quantifier keywords from unexpanded patterns
            if lower in ('1', 'all', 'of') or (lower.isdigit()):
                i += 1
                continue
            result_parts.append(token)
        i += 1

    return " ".join(result_parts)


def extract_stig_tags(tags):
    """Extract STIG IDs, MITRE techniques, and compliance frameworks from tags."""
    stig_ids = []
    mitre_techniques = []
    mitre_tactics = []
    compliance = []

    for tag in (tags or []):
        if tag.startswith('stig.'):
            stig_ids.append(tag[5:])
        elif tag.startswith('compliance.'):
            compliance.append(tag[11:])
        elif tag.startswith('attack.t') and tag[8:9].isdigit():
            mitre_techniques.append(tag[7:].upper())
        elif tag.startswith('attack.'):
            mitre_tactics.append(tag[7:])

    return {
        'stig_ids': stig_ids,
        'mitre_techniques': mitre_techniques,
        'mitre_tactics': mitre_tactics,
        'compliance_frameworks': compliance,
    }


def convert_rule(rule_path, field_map, logsource_map, *, agentic=False):
    try:
        with open(rule_path, 'r') as f:
            rule = yaml.safe_load(f)
    except Exception as e:
        print(f"Error loading {rule_path}: {e}")
        return None

    if not rule or 'detection' not in rule:
        return None

    title = rule.get('title', 'Untitled')
    logsource = rule.get('logsource', {})
    product = logsource.get('product', '')
    service = logsource.get('service', '')
    category = logsource.get('category', '')

    agentic = agentic or 'agentic' in Path(rule_path).parts
    detection = rule['detection']
    if agentic:
        field_map = agentic_fields(field_map)
    raw_source_mapping = logsource_map.get(agentic_source_key(logsource)) if agentic else (
        logsource_map.get(f"{product}_{category}")
        or logsource_map.get(f"{product}_{service}")
        or logsource_map.get(category)
        or logsource_map.get(product)
    )
    source_candidates = normalize_log_source_candidates(raw_source_mapping)
    if agentic:
        source_candidates = agentic_sources(source_candidates, detection, field_map)
    logsource_fallback = False
    if agentic and not source_candidates:
        print(f"WARN: {rule_path}: no compatible agentic log source", file=sys.stderr)
        return None
    if not source_candidates:
        source_candidates = ["OCI Audit Logs"]
        logsource_key = f"{product}_{service}" if service else (f"{product}_{category}" if category else product)
        if logsource_key and logsource_key != '_':
            print(f"WARN: No logsource mapping for '{logsource_key}' in {rule_path}, "
                  f"falling back to OCI Audit Logs", file=sys.stderr)
        logsource_fallback = True
    source_filter = (_join_clauses([source_predicate(source, category) for source in source_candidates])
                     if agentic else build_log_source_filter(source_candidates))
    condition = detection.get('condition', '')

    # Detect aggregation conditions (count(), timeframe)
    requires_aggregation = False
    if 'count(' in str(condition) or rule.get('detection', {}).get('timeframe'):
        requires_aggregation = True
        # Strip aggregation parts — emit only the base filter query
        condition = re.sub(r'\|\s*count\([^)]*\)\s*(by\s+\w+)?\s*(>|<|>=|<=|==|!=)\s*\d+', '', str(condition)).strip()
        if not condition:
            condition = 'selection'

    # Parse condition using the improved tokenizer
    sigma_escapes = rule.get('sigma_value_escapes') is True
    try:
        query_body = parse_condition(condition, detection, field_map, sigma_escapes=sigma_escapes)
    except ValueError as exc:
        print(f"WARN: {rule_path}: {exc}", file=sys.stderr)
        return None

    full_query = source_filter
    if query_body:
        full_query += f" and ({query_body})"

    # Extract STIG and MITRE metadata
    tags = rule.get('tags', [])
    level = rule.get('level', 'medium')
    metadata = extract_stig_tags(tags)

    result = {
        "title": title,
        "description": rule.get('description', ''),
        "query": full_query,
        "sigma_id": rule.get('id', ''),
        "level": level,
        "stig_category": LEVEL_TO_STIG_CAT.get(level, 'CAT II'),
        "tags": tags,
        "mitre_attack": {
            "tactics": metadata['mitre_tactics'],
            "techniques": metadata['mitre_techniques'],
        },
        "logsource": {
            "product": product,
            "service": service,
            "candidates": source_candidates,
        },
    }

    if agentic and (binding := agentic_metadata(rule)):
        result['agentic'] = binding

    # Add STIG/compliance fields only if present
    if metadata['stig_ids']:
        result['stig_ids'] = metadata['stig_ids']
    if metadata['compliance_frameworks']:
        result['compliance_frameworks'] = metadata['compliance_frameworks']
    if rule.get('falsepositives'):
        result['falsepositives'] = rule['falsepositives']
    if rule.get('do_not_overwrite'):
        result['do_not_overwrite'] = True
    if logsource_fallback:
        result['logsource_fallback'] = True
    if requires_aggregation:
        result['requires_aggregation'] = True

    return result


def print_stats(output_path):
    """Print statistics about generated queries."""
    _print_stats(output_path, iter_query_files=iter_query_files, level_to_stig_cat=LEVEL_TO_STIG_CAT)


def validate_queries(output_path):
    """Validate OCL syntax of generated queries."""
    _validate_queries(output_path, iter_query_files=iter_query_files)


def _refresh_catalogs(_output_root):
    """Re-emit catalog/manifest/dashboard-inventory JSONs after a sweep."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    refresh_catalogs(base_dir)


def _sweep_stale_duplicates(output_root, written_by_sigma):
    """Delete stale duplicate query files that share a refreshed sigma_id."""
    return sweep_stale_duplicates(output_root, written_by_sigma, iter_query_files=iter_query_files)


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Convert Sigma rules to OCI Log Analytics queries")
    parser.add_argument('--validate', action='store_true', help='Validate generated OCL syntax')
    parser.add_argument('--stats', action='store_true', help='Print rule statistics')
    args = parser.parse_args()

    field_map, logsource_map = load_config()

    # Determine base directory
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    output_path = os.path.join(base_dir, OUTPUT_DIR)
    rules_path = os.path.join(base_dir, RULES_DIR)

    if not os.path.exists(output_path):
        os.makedirs(output_path)

    existing_index = load_existing_query_index(output_path)
    # Track every sigma_id → canonical path written this run so we can sweep
    # stale duplicate query files at the end. Prior rule renames left orphan
    # files on disk with outdated Log Source filters or field mappings; without
    # the sweep, those orphans get smoke-tested and re-deployed alongside the
    # current canonical query, which is exactly the kind of drift Codex flagged.
    written_by_sigma = {}
    count = 0
    for root, dirs, files in os.walk(rules_path):
        for file in sorted(files):
            if file.endswith('.yaml') or file.endswith('.yml'):
                rule_path = os.path.join(root, file)
                print(f"Processing {rule_path}...")

                result = convert_rule(rule_path, field_map, logsource_map)

                if result:
                    out_rel_path = resolve_output_relative_path(
                        rule_path=rule_path,
                        result=result,
                        output_root=output_path,
                        rules_root=rules_path,
                        existing_index=existing_index,
                    )
                    out_full_path = os.path.join(output_path, out_rel_path)
                    os.makedirs(os.path.dirname(out_full_path), exist_ok=True)

                    if should_skip_existing_output(result, out_full_path):
                        print(f"Skipped {out_full_path} (do_not_overwrite)")
                        if result.get('sigma_id'):
                            existing_index[result['sigma_id']] = out_rel_path
                        continue

                    # Preserve hand-edited fields from existing file
                    if os.path.exists(out_full_path):
                        try:
                            with open(out_full_path) as ef:
                                existing = json.load(ef)
                            result = merge_preserved_fields(result, existing)
                        except (json.JSONDecodeError, KeyError):
                            pass

                    with open(out_full_path, 'w') as f:
                        json.dump(result, f, indent=2)
                    print(f"Generated {out_full_path}")
                    if result.get('sigma_id'):
                        existing_index[result['sigma_id']] = out_rel_path
                        written_by_sigma[result['sigma_id']] = out_full_path
                    count += 1

    removed = _sweep_stale_duplicates(output_path, written_by_sigma)
    catalog_refresh_error = None
    if removed:
        print(f"Removed {len(removed)} stale duplicate query files:")
        for r in removed:
            print(f"  - {r}")
        # Catalog files (queries/catalog.json, manifest.json,
        # dashboard_inventory.json) embed query filenames. After a sweep
        # they reference deleted files, so refresh them in lock-step.
        # We surface refresh failures non-fatally so the converter still
        # finishes its primary job (regenerating queries), but the caller
        # gets a non-zero exit so CI / the user knows catalogs are stale.
        try:
            _refresh_catalogs(output_path)
        except RuntimeError as exc:
            catalog_refresh_error = exc
            print(f"\nWARNING: {exc}", file=sys.stderr)

    print(f"\nConverted {count} rules")
    if catalog_refresh_error is not None:
        sys.exit(2)

    if args.validate:
        print("\nValidating queries...")
        validate_queries(output_path)

    if args.stats:
        print_stats(output_path)


if __name__ == "__main__":
    main()

"""Validate Sigma modifier chains and compile opt-in Sigma string escapes."""

import re
from itertools import product
from re import _parser as regex_parser

MATCH = frozenset({"contains", "startswith", "endswith", "re"})
COMPARISON = frozenset({"gt", "gte", "lt", "lte", "exists"})
SUPPORTED = MATCH | COMPARISON | {"all", "windash"}
DASHES = "-/–—―"
DASH_PREFIX = re.compile(r"(?<!\S)[-/](?=[^\s/-])")
VALUE_TOKEN = re.compile(r"\\[\\*?]|[*?]|.", re.DOTALL)
REGEX_PROLOGUE = re.compile(r"\(\?[aiLmsux]+\)|\(\?#(?:\\.|[^)\\])*\)")
REGEX_VERBOSE_SPACE = re.compile(r"(?:[ \t\n\r\v\f]|\#[^\n]*)*")


def modifier_error(tokens):
    unknown = set(tokens) - SUPPORTED
    if unknown:
        return "unsupported modifier: " + ", ".join(sorted(token or "(empty)" for token in unknown))
    operators = [token for token in tokens if token not in {"all", "windash"}]
    if (len(operators) > 1 or len(tokens) != len(set(tokens))
            or ("windash" in tokens and any(token in COMPARISON | {"re"} for token in operators))
            or ("all" in tokens and "exists" in operators)):
        return "unsupported modifier chain: " + "|".join(tokens)
    return None


def windash_values(value):
    """Expand each command-line flag prefix independently."""
    if not isinstance(value, str):
        raise ValueError("windash requires a string")
    positions = [m.start() for m in DASH_PREFIX.finditer(value)]
    if len(positions) > 5:
        raise ValueError("windash has more than five flag prefixes")
    for variants in product(DASHES, repeat=len(positions)):
        expanded = list(value)
        for index, variant in zip(positions, variants):
            expanded[index] = variant
        yield "".join(expanded)


def string_pattern(value, operator):
    """Return an OCL operator and unquoted pattern for one Sigma string."""
    tokens = VALUE_TOKEN.findall(value)
    prefix = operator in {"contains", "endswith"}
    suffix = operator in {"contains", "startswith"}
    if any(token in {r"\*", r"\?", "?"} for token in tokens):
        def regex_token(token):
            if token == "*":
                return ".*"
            if token == "?":
                return "."
            if token in {r"\*", r"\?"}:
                return f"[{token[1]}]"
            return re.escape(token[1:] if token == r"\\" else token)

        expression = "".join(map(regex_token, tokens))
        return "matches", f"(?is)^{'.*' if prefix else ''}{expression}{'.*' if suffix else ''}$"
    literal = "".join(token[1:] if token == r"\\" else token for token in tokens)
    if prefix or suffix or "*" in tokens:
        return "like", f"{'*' if prefix else ''}{literal}{'*' if suffix else ''}"
    return "=", literal


def has_edge_anchor(parsed, flags, *, start, anchors):
    if not parsed:
        return False
    operator, value = parsed[0 if start else -1]
    if operator == regex_parser.AT:
        line_anchor = regex_parser.AT_BEGINNING if start else regex_parser.AT_END
        return value in anchors and not (value == line_anchor and flags & re.MULTILINE)
    if operator == regex_parser.SUBPATTERN:
        _, add_flags, remove_flags, body = value
        return has_edge_anchor(body, (flags | add_flags) & ~remove_flags, start=start, anchors=anchors)
    if operator == regex_parser.BRANCH:
        return all(has_edge_anchor(branch, flags, start=start, anchors=anchors) for branch in value[1])
    return False


def regex_search_pattern(pattern):
    """Preserve Sigma search behavior when OCL matches consumes the whole field."""
    try:
        parsed = regex_parser.parse(pattern, 0)
    except (TypeError, re.error) as exc:
        raise ValueError(f"invalid agentic Sigma regex: {exc}") from exc
    flags = parsed.state.flags
    starts = has_edge_anchor(parsed, flags, start=True,
                             anchors={regex_parser.AT_BEGINNING, regex_parser.AT_BEGINNING_STRING})
    ends = has_edge_anchor(parsed, flags, start=False, anchors={regex_parser.AT_END_STRING})
    if starts and ends:
        return pattern

    # Keep global flags outside the non-capturing group.
    offset = 0
    prologue = REGEX_PROLOGUE.match(pattern, offset)
    while prologue:
        offset = prologue.end()
        next_token = REGEX_VERBOSE_SPACE.match(pattern, offset).end() if flags & re.VERBOSE else offset
        prologue = REGEX_PROLOGUE.match(pattern, next_token)

    prefix = "" if starts else "(?s:.*)"
    suffix = "" if ends else "(?s:.*)"
    if has_edge_anchor(parsed, flags, start=False,
                       anchors={regex_parser.AT_END, regex_parser.AT_END_STRING}):
        # A non-multiline dollar can match before the final line terminator.
        suffix = r"(?:\r\n|[\n\r\x85\u2028\u2029])?"
    body = pattern[offset:] + ("\n" if flags & re.VERBOSE else "")
    return f"{pattern[:offset]}{prefix}(?:{body}){suffix}"

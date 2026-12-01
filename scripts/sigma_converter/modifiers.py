"""Validate Sigma modifier chains and compile opt-in Sigma string escapes."""

import re
from itertools import product

MATCH = frozenset({"contains", "startswith", "endswith", "re"})
COMPARISON = frozenset({"gt", "gte", "lt", "lte", "exists"})
SUPPORTED = MATCH | COMPARISON | {"all", "windash"}
DASHES = "-/–—―"
DASH_PREFIX = re.compile(r"(?<!\S)[-/](?=[^\s/-])")
VALUE_TOKEN = re.compile(r"\\[\\*?]|[*?]|.", re.DOTALL)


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

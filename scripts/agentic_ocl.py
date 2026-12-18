"""Evaluate the SEARCH-only subset emitted for imported agentic rules."""

import re
from functools import lru_cache

TOKEN = re.compile(r"\s*('(?:\\.|[^'\\])*'|>=|<=|!=|[()=<>]|[^\s()=<>!]+)")


def unquote(token):
    return re.sub(r"\\(['\\])", r"\1", token[1:-1]) if token.startswith("'") else token


@lru_cache(maxsize=2048)
def parse(query):
    tokens = [match[1] for match in TOKEN.finditer(query)]
    if not tokens or "".join(match[0] for match in TOKEN.finditer(query)).strip() != query.strip():
        raise ValueError("Unsupported OCL token")
    index = 0

    def peek():
        return tokens[index] if index < len(tokens) else None

    def take(expected=None):
        nonlocal index
        token = peek()
        if token is None or expected and token != expected:
            raise ValueError("Invalid SEARCH expression")
        index += 1
        return token

    def primary():
        if peek() == "(":
            take("(")
            value = disjunction()
            take(")")
            return value
        if peek() == "not":
            take("not")
            return ("not", primary())
        field = unquote(take())
        operator = take()
        if operator not in {"=", "like", "matches", "!=", ">", "<", ">=", "<="}:
            raise ValueError(f"Unsupported SEARCH operator {operator}")
        return ("compare", field, operator, unquote(take()))

    def conjunction():
        parts = [primary()]
        while peek() == "and":
            take("and")
            parts.append(primary())
        return parts[0] if len(parts) == 1 else ("and", *parts)

    def disjunction():
        parts = [conjunction()]
        while peek() == "or":
            take("or")
            parts.append(conjunction())
        return parts[0] if len(parts) == 1 else ("or", *parts)

    tree = disjunction()
    if peek() is not None:
        raise ValueError("SEARCH expression contains trailing tokens")
    return tree


@lru_cache(maxsize=2048)
def wildcard_pattern(pattern):
    return re.compile(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."), re.IGNORECASE | re.DOTALL)


def evaluate(tree, fields):
    kind, *args = tree
    if kind == "and":
        return all(evaluate(child, fields) for child in args)
    if kind == "or":
        return any(evaluate(child, fields) for child in args)
    if kind == "not":
        return not evaluate(args[0], fields)
    field, operator, expected = args
    actual = fields.get(field)
    if actual is None:
        return False
    if operator == "like":
        return wildcard_pattern(expected).fullmatch(str(actual)) is not None
    if operator == "matches":
        return re.search(expected, str(actual)) is not None
    equal = str(actual).casefold() == expected.casefold()
    if operator in {"=", "!="}:
        return equal if operator == "=" else not equal
    actual, expected = float(actual), float(expected)
    if operator == "<":
        return actual < expected
    if operator == ">":
        return actual > expected
    if operator == "<=":
        return actual <= expected
    return actual >= expected

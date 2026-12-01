"""Find inert scalar telemetry controls using the source Sigma condition."""

import ast
import re
from collections import defaultdict
from fnmatch import fnmatchcase
from functools import lru_cache
from itertools import product
from re import _constants as regex_op
from re import _parser as regex_parser
from urllib.parse import unquote

QUANTIFIER = re.compile(r"\b(1|all)\s+of\s+(them|\w+\*)")
STRING_TOKEN = re.compile(r"\\[\\*?]|[*?]|.", re.DOTALL)
FLAGS = "-/–—―"
FLAG_PREFIX = re.compile(r"(?<!\S)[-/](?=[^\s/-])")
TEXT_MODIFIERS = {"contains", "startswith", "endswith", "windash", "re"}
COMMAND_FIELDS = {"CommandLine", "ParentCommandLine"}


def as_list(value):
    return value if isinstance(value, list) else [value]


def junction(kind, children):
    return (kind, *children)


def condition_tree(detection, paths):
    selections = {}
    for name, selection in detection.items():
        if name == "condition":
            continue
        rows = []
        for row in as_list(selection):
            predicates = []
            for key, value in row.items():
                field, *modifiers = key.split("|")
                unsupported = set(modifiers) - TEXT_MODIFIERS - {"all", "exists"}
                if unsupported:
                    raise ValueError(f"Unsupported fixture modifiers: {', '.join(sorted(unsupported))}")
                values = [value] if "exists" in modifiers else as_list(value)
                predicates.append(junction(
                    "and" if "all" in modifiers else "or",
                    (("field", paths[field], field, tuple(modifiers), item) for item in values),
                ))
            rows.append(junction("and", predicates))
        selections[name] = junction("or", rows)

    def expand(match):
        quantity, pattern = match.groups()
        names = [name for name in selections if pattern == "them" or fnmatchcase(name, pattern)]
        if not names:
            raise ValueError("Sigma condition selects no expressions")
        joiner = " and " if quantity == "all" else " or "
        return "(" + joiner.join(names) + ")"

    def visit(node):
        if isinstance(node, ast.Name):
            return selections[node.id]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return ("not", visit(node.operand))
        if isinstance(node, ast.BoolOp):
            return junction("and" if isinstance(node.op, ast.And) else "or", map(visit, node.values))
        raise ValueError("Unsupported Sigma fixture condition")

    return visit(ast.parse(QUANTIFIER.sub(expand, detection["condition"]), mode="eval").body)


def text_pattern(modifiers, expected):
    if "re" in modifiers:
        return expected
    flags = {m.start() for m in FLAG_PREFIX.finditer(expected)} if "windash" in modifiers else set()
    parts = []
    offset = 0
    for token in STRING_TOKEN.findall(expected):
        if offset in flags:
            parts.append("[" + re.escape(FLAGS) + "]")
        elif token in {"*", "?"}:
            parts.append(".*" if token == "*" else ".")
        else:
            parts.append(re.escape(token[-1] if len(token) == 2 else token))
        offset += len(token)
    prefix = ".*" if {"contains", "endswith"}.intersection(modifiers) else ""
    suffix = ".*" if {"contains", "startswith"}.intersection(modifiers) else ""
    return "(?is)\\A" + prefix + "".join(parts) + suffix + "\\Z"


@lru_cache(maxsize=4096)
def matcher(modifiers, expected):
    return re.compile(text_pattern(modifiers, expected))


def predicate_matches(predicate, value):
    _, _, _, modifiers, expected = predicate
    if "exists" in modifiers:
        return (value is not None) == expected
    if value is None or expected is None:
        return value is expected
    if isinstance(expected, str):
        return matcher(modifiers, expected).search(str(value)) is not None
    return value == expected


def sigma_matches(tree, values):
    kind, *children = tree
    if kind == "field":
        return predicate_matches(tree, values.get(children[0]))
    if kind == "not":
        return not sigma_matches(children[0], values)
    matched = (sigma_matches(child, values) for child in children)
    return all(matched) if kind == "and" else any(matched)


def branches(tree, wanted=True):
    kind, *children = tree
    if kind == "field":
        yield ((tree, wanted),)
    elif kind == "not":
        yield from branches(children[0], not wanted)
    elif (kind == "and") == wanted:
        for selections in product(*(branches(child, wanted) for child in children)):
            yield sum(selections, ())
    else:
        for child in children:
            yield from branches(child, wanted)


def regex_examples(expression):
    """Emit short examples for the regular-expression operators in this corpus."""
    def examples(tokens):
        pieces = []
        for op, arg in tokens:
            if op == regex_op.LITERAL:
                values = [chr(arg)]
            elif op == regex_op.NOT_LITERAL:
                values = ["x" if arg != ord("x") else "y"]
            elif op in {regex_op.ANY, regex_op.ANY_ALL}:
                values = ["x"]
            elif op == regex_op.AT:
                values = [""]
            elif op == regex_op.SUBPATTERN:
                values = examples(arg[-1])
            elif op == regex_op.BRANCH:
                values = [value for part in arg[1] for value in examples(part)]
            elif op in {regex_op.MAX_REPEAT, regex_op.MIN_REPEAT}:
                minimum, maximum, repeated = arg
                values = [value * count for value in examples(repeated)
                          for count in (minimum, min(maximum, minimum + 1))]
            elif op in {regex_op.IN, regex_op.CATEGORY}:
                allowed = arg if op == regex_op.IN else [(op, arg)]
                if allowed[0][0] == regex_op.NEGATE:
                    raise ValueError("Negated character class requires an explicit fixture")
                values = []
                for item, value in allowed:
                    if item == regex_op.LITERAL:
                        values.append(chr(value))
                    elif item == regex_op.RANGE:
                        values.append(chr(value[0]))
                    elif item == regex_op.CATEGORY:
                        values.append({
                            regex_op.CATEGORY_DIGIT: "0", regex_op.CATEGORY_SPACE: " ",
                            regex_op.CATEGORY_WORD: "x", regex_op.CATEGORY_NOT_SPACE: "x",
                        }[value])
            else:
                raise ValueError(f"Unsupported fixture regex operator {op}")
            pieces.append(list(dict.fromkeys(values)))
        return ("".join(parts) for parts in product(*pieces))

    return examples(regex_parser.parse(expression, 0))


def proposals(predicate):
    _, _, field, modifiers, expected = predicate
    if "exists" in modifiers:
        yield "offline-fixture" if expected else None
    elif isinstance(expected, str):
        for value in regex_examples(text_pattern(modifiers, expected)):
            if field in COMMAND_FIELDS:
                yield "offline-fixture " + value
            else:
                yield value
    else:
        yield expected


def telemetry_safe(field, value):
    if not isinstance(value, str):
        return True
    if field in COMMAND_FIELDS:
        return value.startswith("offline-fixture ") and not re.search(r"[;|&`<>\r\n]|\$\(", value)
    if field in {"cs-uri-stem", "cs-uri-query", "c-uri", "c-uri-stem", "c-uri-query", "cs-headers"}:
        return not re.search(r"[<>`\r\n]|\.\./|\$\{|\$\(", unquote(value), re.I)
    return True


def join_fragments(left, right):
    if not isinstance(left, str) or not isinstance(right, str):
        return
    if left in right:
        yield right
    elif right in left:
        yield left
    else:
        for size in range(min(len(left), len(right)), 0, -1):
            if left.endswith(right[:size]):
                yield left + right[size:]
                break
        yield left + " " + right


def field_candidates(constraints, initial):
    yield from (initial, None, "offline-fixture")
    positive = []
    for predicate, wanted in constraints:
        proposals_for_field = list(dict.fromkeys(proposals(predicate)))
        yield from proposals_for_field
        if wanted:
            positive.append(proposals_for_field)
    if len(positive) < 2:
        return
    for values in product(*positive):
        merged = [values[0]]
        for value in values[1:]:
            merged = [joined for left in merged
                      for pair in ((left, value), (value, left)) for joined in join_fragments(*pair)]
        yield from merged


def field_assignments(fields, baseline):
    if not fields:
        yield {}
        return
    (path, constraints), *remaining = fields
    tried = set()
    for value in field_candidates(constraints, baseline.get(path)):
        if value in tried:
            continue
        tried.add(value)
        if all(telemetry_safe(pred[2], value) and predicate_matches(pred, value) == wanted
               for pred, wanted in constraints):
            for other in field_assignments(remaining, baseline):
                yield other | {path: value}


def controls(tree, baseline):
    """Return a positive and a one-field near miss, or None if no pair is found."""
    predicates = defaultdict(dict)
    for branch in branches(tree):
        for predicate, _ in branch:
            predicates[predicate[1]][predicate] = None

    for branch in branches(tree):
        by_field = defaultdict(list)
        for predicate, wanted in branch:
            by_field[predicate[1]].append((predicate, wanted))
        for values in field_assignments(list(by_field.items()), baseline):
            positive = baseline | values
            for path, checks in predicates.items():
                value = positive.get(path)
                edits = []
                if isinstance(value, str):
                    edits.extend(value[:i] + "~" + value[i + 1:] for i in range(len(value)))
                    edits.extend(("~" + value, value + "~"))
                edits.extend(v for pred in checks for v in proposals(pred))
                edits.extend((baseline.get(path), "offline-fixture", None))
                for edit in edits:
                    if edit == value or not all(telemetry_safe(pred[2], edit) for pred in checks):
                        continue
                    negative = positive | {path: edit}
                    if not sigma_matches(tree, negative):
                        return positive, negative
    return None

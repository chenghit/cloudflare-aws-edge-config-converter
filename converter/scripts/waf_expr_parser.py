"""Cloudflare WAF expression parser — recursive descent.

Parses Cloudflare rule expressions into a conditions tree (nested dicts).
Also provides a serializer for round-trip validation.

Grammar:
  expr     = or_expr
  or_expr  = and_expr (("or" | "||") and_expr)*
  and_expr = not_expr (("and" | "&&") not_expr)*
  not_expr = ("not" | "!") not_expr | atom
  atom     = "(" expr ")" | match_call | operand [op value]
  operand  = field | func "(" operand ["," option] ")"

Leaf conditions are {"field", "operator", "value"} plus, when the field is
wrapped in functions, "functions": a list in the order Cloudflare applies them
(innermost first), drawn from _WRAP_FUNCS.

Values are typed so that a literal can never be mistaken for a list or a set:
  "text" / 123 / True   a plain string, number or boolean
  {"ip": "1.2.3.0/24"}  an unquoted IP, CIDR or IP range
  {"list": "name"}      a list reference ($name)
  {"set": [...]}        an inline set of the plain/ip items above
"""

from __future__ import annotations
import ipaddress
import re
from enum import Enum, auto
from typing import Any

# ── Token types ──────────────────────────────────────────────────────────────

class TT(Enum):
    FIELD = auto()
    IP = auto()         # address, CIDR or a..b range
    STRING = auto()
    NUMBER = auto()
    LBRACE = auto()     # {
    RBRACE = auto()     # }
    LPAREN = auto()     # (
    RPAREN = auto()     # )
    COMMA = auto()
    DOLLAR = auto()     # $
    AND = auto()
    OR = auto()
    NOT = auto()
    OP = auto()         # eq, ne, contains, matches, wildcard, strict_wildcard,
                        # in, gt, lt, ge, le, ==, !=, ~, >, <, >=, <=
    EOF = auto()

# Operators: English notation and C-like notation
_OP_ENGLISH = {"eq", "ne", "contains", "matches", "wildcard", "in", "gt", "lt", "ge", "le"}
_OP_CLIKE = {"==", "!=", "~", ">", "<", ">=", "<="}
_OP_NORMALIZE = {
    "==": "eq", "!=": "ne", "~": "matches",
    ">": "gt", "<": "lt", ">=": "ge", "<=": "le",
}
# Functions that are themselves a comparison: starts_with(operand, "value")
_MATCH_FUNCS = {"starts_with", "ends_with"}
# Functions that wrap the left-hand operand
_WRAP_FUNCS = {"lower", "upper", "len", "url_decode"}

_IP_RE = re.compile(r'[0-9A-Fa-f:]*[:.][0-9A-Fa-f:.]*(?:/\d+)?')

# Known Cloudflare field prefixes (for reference — tokenizer uses character-based scanning)
# Fields are identified by isalpha/isalnum + '._' characters in the tokenizer.


# ── Tokenizer ────────────────────────────────────────────────────────────────

class Token:
    __slots__ = ("type", "value", "pos")
    def __init__(self, type: TT, value: Any, pos: int):
        self.type = type
        self.value = value
        self.pos = pos
    def __repr__(self):
        return f"Token({self.type.name}, {self.value!r}, @{self.pos})"


def tokenize(expr: str) -> list[Token]:
    tokens = []
    i = 0
    n = len(expr)

    while i < n:
        # Skip whitespace
        if expr[i].isspace():
            i += 1
            continue

        pos = i

        # Parentheses and braces
        if expr[i] == '(':
            tokens.append(Token(TT.LPAREN, '(', pos))
            i += 1
        elif expr[i] == ')':
            tokens.append(Token(TT.RPAREN, ')', pos))
            i += 1
        elif expr[i] == '{':
            tokens.append(Token(TT.LBRACE, '{', pos))
            i += 1
        elif expr[i] == '}':
            tokens.append(Token(TT.RBRACE, '}', pos))
            i += 1
        elif expr[i] == ',':
            tokens.append(Token(TT.COMMA, ',', pos))
            i += 1
        elif expr[i] == '$':
            tokens.append(Token(TT.DOLLAR, '$', pos))
            i += 1

        # C-like logical operators
        elif expr[i:i+2] == '&&':
            tokens.append(Token(TT.AND, 'and', pos))
            i += 2
        elif expr[i:i+2] == '||':
            tokens.append(Token(TT.OR, 'or', pos))
            i += 2
        elif expr[i:i+2] == '^^':
            raise ParseError("The xor operator is not supported", pos, expr)
        elif expr[i] == '!' and expr[i+1:i+2] != '=':
            tokens.append(Token(TT.NOT, 'not', pos))
            i += 1

        # Two-char C-like operators
        elif expr[i:i+2] in ('==', '!=', '>=', '<='):
            tokens.append(Token(TT.OP, expr[i:i+2], pos))
            i += 2
        elif expr[i] in ('>', '<'):
            tokens.append(Token(TT.OP, expr[i], pos))
            i += 1
        elif expr[i] == '~':
            tokens.append(Token(TT.OP, '~', pos))
            i += 1

        # Raw string: r"..." or r#"..."# (any number of #)
        elif expr[i] == 'r' and re.match(r'#*"', expr[i+1:]):
            hashes = re.match(r'#*', expr[i+1:]).group()
            start = i + 1 + len(hashes) + 1
            end = expr.find('"' + hashes, start)
            if end < 0:
                raise ParseError("Unterminated raw string", pos, expr)
            tokens.append(Token(TT.STRING, (True, expr[start:end]), pos))
            i = end + 1 + len(hashes)

        # Quoted string. Its escapes depend on the operator, so the token keeps
        # the source text and the parser decodes it.
        elif expr[i] == '"':
            i += 1
            start = i
            while i < n and expr[i] != '"':
                i += 2 if expr[i] == '\\' else 1
            if i >= n:
                raise ParseError("Unterminated string", pos, expr)
            tokens.append(Token(TT.STRING, (False, expr[start:i]), pos))
            i += 1

        # IP address, CIDR or range (IPv6 may start with a letter or a colon)
        elif (m := _IP_RE.match(expr, i)) and _is_ip_literal(m.group()):
            tokens.append(Token(TT.IP, m.group(), pos))
            i = m.end()

        # Number
        elif expr[i].isdigit() or (expr[i] == '-' and i + 1 < n and expr[i+1].isdigit()):
            m = re.compile(r'-?\d+(\.\d+)?').match(expr, i)
            i = m.end()
            if i < n and (expr[i].isalnum() or expr[i] in '._:/'):
                raise ParseError(f"Malformed number or address: {expr[pos:i+1]!r}", pos, expr)
            tokens.append(Token(TT.NUMBER, float(m.group()) if m.group(1) else int(m.group()), pos))

        # Word: keyword, operator, field, or function name
        elif expr[i].isalpha() or expr[i] == '_':
            start = i
            while i < n and (expr[i].isalnum() or expr[i] in '._'):
                i += 1
            word = expr[start:i]

            # "strict wildcard" is a two-word operator
            if word == "strict":
                j = i
                while j < n and expr[j].isspace():
                    j += 1
                if expr[j:j+8] == "wildcard":
                    tokens.append(Token(TT.OP, "strict_wildcard", pos))
                    i = j + 8
                    continue

            if word == "and":
                tokens.append(Token(TT.AND, "and", pos))
            elif word == "or":
                tokens.append(Token(TT.OR, "or", pos))
            elif word == "not":
                tokens.append(Token(TT.NOT, "not", pos))
            elif word == "xor":
                raise ParseError("The xor operator is not supported", pos, expr)
            elif word in _OP_ENGLISH:
                tokens.append(Token(TT.OP, word, pos))
            else:
                tokens.append(Token(TT.FIELD, word, pos))
        else:
            raise ParseError(f"Unexpected character: {expr[i]!r}", pos, expr)

    tokens.append(Token(TT.EOF, None, len(expr)))
    return tokens


def _is_ip_literal(text: str) -> bool:
    try:
        to_cidrs(text)
        return True
    except ValueError:
        return False


def _unescape(raw: bool, text: str, operator: str, pos: int, expr: str) -> str:
    """Decode a string literal the way Cloudflare does for this operator.

    After `matches` a quoted string holds a regex: backslashes belong to the
    regex and stay, except that `\\"` outside a character class is a plain quote.
    Everywhere else only `\\"` and `\\\\` are escapes. Raw strings are literal."""
    if raw:
        return text
    out, i, in_class = [], 0, False
    while i < len(text):
        c = text[i]
        if c != "\\":
            if operator == "matches":
                in_class = c == "[" or (in_class and c != "]")
            out.append(c)
            i += 1
            continue
        nxt = text[i+1:i+2]
        if operator == "matches":
            out.append('"' if nxt == '"' and not in_class else c + nxt)
        elif nxt in ('"', "\\"):
            out.append(nxt)
        else:
            raise ParseError(f"Unsupported escape sequence in string: {c + nxt!r}", pos, expr)
        i += 2
    return "".join(out)


# ── Parser ───────────────────────────────────────────────────────────────────

class ParseError(Exception):
    def __init__(self, msg: str, pos: int = -1, expr: str = ""):
        self.pos = pos
        self.expr = expr
        super().__init__(f"{msg} (at position {pos})" if pos >= 0 else msg)


class Parser:
    def __init__(self, tokens: list[Token], expr: str):
        self.tokens = tokens
        self.expr = expr
        self.pos = 0

    def peek(self) -> Token:
        return self.tokens[self.pos]

    def advance(self) -> Token:
        t = self.tokens[self.pos]
        self.pos += 1
        return t

    def expect(self, tt: TT) -> Token:
        t = self.advance()
        if t.type != tt:
            raise ParseError(f"Expected {tt.name}, got {t.type.name} ({t.value!r})", t.pos, self.expr)
        return t

    # ── Grammar rules ──

    def parse(self) -> dict:
        result = self.parse_or()
        if self.peek().type != TT.EOF:
            t = self.peek()
            raise ParseError(f"Unexpected token after expression: {t.value!r}", t.pos, self.expr)
        return result

    def parse_or(self) -> dict:
        left = self.parse_and()
        items = [left]
        while self.peek().type == TT.OR:
            self.advance()
            items.append(self.parse_and())
        return _flat("or", items)

    def parse_and(self) -> dict:
        left = self.parse_not()
        items = [left]
        while self.peek().type == TT.AND:
            self.advance()
            items.append(self.parse_not())
        return _flat("and", items)

    def parse_not(self) -> dict:
        if self.peek().type == TT.NOT:
            self.advance()
            return {"op": "not", "item": self.parse_not()}
        return self.parse_atom()

    def parse_atom(self) -> dict:
        t = self.peek()

        # Parenthesized expression
        if t.type == TT.LPAREN:
            self.advance()
            result = self.parse_or()
            self.expect(TT.RPAREN)
            return result

        if t.type == TT.FIELD:
            if t.value in _MATCH_FUNCS and self._next_is_call():
                return self.parse_match_call()
            return self.parse_comparison()

        raise ParseError(f"Unexpected token: {t.type.name} ({t.value!r})", t.pos, self.expr)

    def _next_is_call(self) -> bool:
        return self.tokens[self.pos + 1].type == TT.LPAREN

    def parse_operand(self) -> dict:
        """field, or a field wrapped in functions → {"field"[, "functions"]}"""
        t = self.expect(TT.FIELD)
        if self.peek().type != TT.LPAREN:
            return {"field": t.value}
        if t.value not in _WRAP_FUNCS:
            raise ParseError(f"Unsupported function: {t.value}()", t.pos, self.expr)
        self.advance()
        inner = self.parse_operand()
        name = t.value
        if self.peek().type == TT.COMMA:
            self.advance()
            opt = self.expect(TT.STRING).value[1]
            if name != "url_decode" or opt != "r":
                raise ParseError(f"Unsupported option {opt!r} for {name}()", t.pos, self.expr)
            name = "url_decode_recursive"
        self.expect(TT.RPAREN)
        return {**inner, "functions": inner.get("functions", []) + [name]}

    def parse_match_call(self) -> dict:
        name = self.advance().value
        self.expect(TT.LPAREN)
        operand = self.parse_operand()
        self.expect(TT.COMMA)
        value = self.parse_value(name)
        self.expect(TT.RPAREN)
        return {"operator": name, "value": value, **operand}

    def parse_comparison(self) -> dict:
        operand = self.parse_operand()
        if self.peek().type != TT.OP:
            # No operator follows: a bare boolean field such as `ssl`
            return {"operator": "eq", "value": True, **operand}
        tok = self.advance().value
        op = _OP_NORMALIZE.get(tok, tok)
        return {"operator": op, "value": self.parse_value(op), **operand}

    def parse_value(self, operator: str = "eq") -> Any:
        t = self.peek()
        if t.type == TT.DOLLAR:
            self.advance()
            return {"list": self.expect(TT.FIELD).value}
        if t.type == TT.LBRACE:
            self.advance()
            items = []
            while self.peek().type != TT.RBRACE:
                items.append(self.parse_scalar(operator))
            self.advance()
            return {"set": items}
        return self.parse_scalar(operator)

    def parse_scalar(self, operator: str) -> Any:
        t = self.advance()
        if t.type == TT.STRING:
            return _unescape(*t.value, operator, t.pos, self.expr)
        if t.type == TT.NUMBER:
            return t.value
        if t.type == TT.IP:
            return {"ip": t.value}
        if t.type == TT.FIELD and t.value in ("true", "false"):
            return t.value == "true"
        raise ParseError(f"Expected value, got {t.type.name} ({t.value!r})", t.pos, self.expr)


def _flat(op: str, items: list) -> dict:
    """AND/OR node. Brackets around the same operator carry no meaning, so
    `a and (b and c)` and `a and b and c` give the same tree."""
    flat = []
    for i in items:
        flat += i["items"] if i.get("op") == op else [i]
    return flat[0] if len(flat) == 1 else {"op": op, "items": flat}


# ── Serializer (conditions tree → expression string) ─────────────────────────

def serialize(cond: dict) -> str:
    """Convert a conditions tree back to a Cloudflare expression string."""
    if "op" in cond:
        op = cond["op"]
        if op == "and":
            parts = [_serialize_child(c, "and") for c in cond["items"]]
            return " and ".join(parts)
        if op == "or":
            parts = [_serialize_child(c, "or") for c in cond["items"]]
            return " or ".join(parts)
        if op == "not":
            child = _serialize_child(cond["item"], "not")
            return f"not {child}"

    # Leaf condition
    operand = cond["field"]
    for fn in cond.get("functions", []):
        operand = (f'url_decode({operand}, "r")' if fn == "url_decode_recursive"
                   else f"{fn}({operand})")
    operator = cond["operator"]
    value = cond["value"]
    if operator in _MATCH_FUNCS:
        return f'{operator}({operand}, {_format_value(value, operator)})'
    if operator == "eq" and value is True:
        return operand
    op_out = "strict wildcard" if operator == "strict_wildcard" else operator
    return f'{operand} {op_out} {_format_value(value, operator)}'


def _serialize_child(cond: dict, parent_op: str) -> str:
    """Serialize a child, adding parens if needed for precedence."""
    s = serialize(cond)
    if "op" in cond:
        child_op = cond["op"]
        # Need parens if child has lower precedence than parent
        if parent_op == "and" and child_op == "or":
            return f"({s})"
        if parent_op == "not" and child_op in ("and", "or"):
            return f"({s})"
    return s


def _format_value(value: Any, operator: str) -> str:
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, dict):
        if "ip" in value:
            return value["ip"]
        if "list" in value:
            return f"${value['list']}"
        return "{" + " ".join(_format_value(v, operator) for v in value["set"]) + "}"
    if '"' in value or "\\" in value:
        hashes = "#"
        while '"' + hashes in value:
            hashes += "#"
        return f'r{hashes}"{value}"{hashes}'
    return f'"{value}"'


# ── Round-trip structural comparison ─────────────────────────────────────────

def _normalize_tree(cond: dict) -> dict:
    """Normalize a conditions tree for structural comparison.
    Sorts AND/OR operands for order-independent comparison."""
    if "op" in cond:
        op = cond["op"]
        if op in ("and", "or"):
            items = sorted([_normalize_tree(c) for c in cond["items"]],
                           key=lambda x: _tree_sort_key(x))
            return {"op": op, "items": items}
        if op == "not":
            return {"op": "not", "item": _normalize_tree(cond["item"])}
    # Leaf — the order of items in a set carries no meaning
    result = dict(cond)
    if isinstance(result.get("value"), dict) and "set" in result["value"]:
        result["value"] = {"set": sorted(result["value"]["set"], key=repr)}
    return result


def _tree_sort_key(cond: dict) -> str:
    """Generate a sort key for a conditions tree node."""
    if "op" in cond:
        return f"0_{cond['op']}_{serialize(cond)}"
    return f"1_{cond.get('field', '')}_{cond.get('operator', '')}_{cond.get('value', '')}"


def trees_equal(a: dict, b: dict) -> bool:
    """Structurally compare two conditions trees (order-independent for AND/OR)."""
    return _normalize_tree(a) == _normalize_tree(b)


def round_trip_validate(expr: str) -> tuple[bool, dict, str]:
    """Parse expr, serialize back, re-parse, compare trees.
    Returns (ok, conditions_tree, error_message)."""
    try:
        tree1 = parse(expr)
    except ParseError as e:
        return False, {}, f"Parse error: {e}"

    serialized = serialize(tree1)
    try:
        tree2 = parse(serialized)
    except ParseError as e:
        return False, tree1, f"Round-trip parse error on serialized form: {e}"

    if trees_equal(tree1, tree2):
        return True, tree1, ""
    return False, tree1, f"Round-trip mismatch: original parsed differently from serialized"


# ── IP address utilities ─────────────────────────────────────────────────────

def is_ipv6(addr: str) -> bool:
    return ":" in addr.split("/")[0]


def to_cidrs(text: str) -> list[str]:
    """CIDRs covering a Cloudflare address, CIDR or `a..b` range. Raises
    ValueError on anything else. AWS IP sets reject /0, so it is split in two."""
    if ".." in text:
        first, last = (ipaddress.ip_address(p) for p in text.split("..", 1))
        if first.version != last.version:
            raise ValueError(f"mixed address families in range: {text}")
        nets = list(ipaddress.summarize_address_range(first, last))
    else:
        nets = [ipaddress.ip_network(text, strict=False)]
    return [str(n) for net in nets
            for n in (net.subnets() if net.prefixlen == 0 else [net])]


def ip_values(value: Any) -> list[str]:
    """The address strings in an ip.src value: one address or an inline set."""
    items = value["set"] if isinstance(value, dict) and "set" in value else [value]
    return [v["ip"] if isinstance(v, dict) else str(v) for v in items]


def ensure_cidr(addr: str) -> str:
    if "/" in addr:
        return addr
    return f"{addr}/128" if is_ipv6(addr) else f"{addr}/32"


def extract_ip_sets(cond: dict, rule_name: str, position: int = 0,
                    scope_tag: str = "") -> list[dict]:
    """Walk conditions tree, find all ip.src leaves with literal addresses, extract IP sets.
    Returns list of {"name": ..., "addresses": [...]} dicts.
    Also annotates each leaf node with "_ip_set_names" for generator matching.

    `scope_tag` is a GLOBALLY-UNIQUE-per-rule prefix (e.g. "c5" = custom rule at
    position 5) that the caller must supply. Without it, two rules could mint the
    same inline-set name: rule "x" branch #2 → "x_2" collides with rule "x_2"
    branch #0 → "x_2". Those names key the IP-set resources AND the generator's
    reference map, so a collision silently drops one set's addresses and points
    its rule at the other set's IPs (confirmed data-loss bug, 2026-07-12). The
    tag makes the name space disjoint per rule: `<tag>_<slug><suffix>`. Note
    sanitize_logical_id strips _/-/. all alike, so the tag must differ in DIGITS
    or LETTERS, never just punctuation — `c5`/`c6` is safe."""
    ip_sets = []
    _counter = [0]

    slug = re.sub(r'[^a-z0-9]+', '_', rule_name.lower()).strip('_')
    if len(slug) < 3:
        slug = f"rule_{position}"
    if scope_tag:
        slug = f"{scope_tag}_{slug}"

    def _walk(node: dict):
        if "op" in node:
            if node["op"] in ("and", "or"):
                for item in node["items"]:
                    _walk(item)
            elif node["op"] == "not":
                _walk(node["item"])
            return

        # Leaf: inline IP set, or a single address compared with eq / ne
        if node.get("field", "") == "ip.src" and node.get("operator") in ("in", "eq", "ne"):
            value = node.get("value")
            if isinstance(value, dict) and "list" not in value:
                addrs = [c for a in ip_values(value) for c in to_cidrs(a)]
                v4 = [a for a in addrs if not is_ipv6(a)]
                v6 = [a for a in addrs if is_ipv6(a)]
                suffix = f"_{_counter[0]}" if _counter[0] > 0 else ""
                _counter[0] += 1
                names = []
                if v4:
                    name_v4 = f"{slug}{suffix}-ipv4"
                    ip_sets.append({"name": name_v4, "addresses": v4})
                    names.append(name_v4)
                if v6:
                    name_v6 = f"{slug}{suffix}-ipv6"
                    ip_sets.append({"name": name_v6, "addresses": v6})
                    names.append(name_v6)
                # Annotate the leaf so generator can match precisely
                node["_ip_set_names"] = names

    _walk(cond)
    return ip_sets


# ── Public API ───────────────────────────────────────────────────────────────

def parse(expr: str) -> dict:
    """Parse a Cloudflare expression string into a conditions tree."""
    tokens = tokenize(expr.strip())
    parser = Parser(tokens, expr)
    return parser.parse()

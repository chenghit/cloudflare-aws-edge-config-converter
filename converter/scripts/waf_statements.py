"""Cloudflare condition tree → AWS WAF statement.

This module is the single definition of what the WAF converter can express. The
analyzers call `unsupported_terms()` to decide whether a rule converts, and the
generator calls `conditions_to_statement()` to emit it, so the two can never
disagree. A term with no faithful AWS form raises Unsupported; nothing in here
guesses a field, an operator or a placeholder.
"""
import re

from waf_expr_parser import to_cidrs, ip_values

# AWS limits per statement
MAX_ASN_PER_STATEMENT = 100
MAX_COUNTRIES_PER_STATEMENT = 50
MAX_REGEX_LEN = 200
MAX_STRING_MATCH_LEN = 200
STRING_SET_REGEX_THRESHOLD = 3


class Unsupported(Exception):
    """The converter has no faithful AWS form for this term."""


# ── Supported fields ─────────────────────────────────────────────────────────

URI_PATH = {"UriPath": {}}
QUERY_STRING = {"QueryString": {}}


def _header(name):
    return {"SingleHeader": {"Name": name}}


FIELD_TO_MATCH = {
    "http.request.uri.path": URI_PATH,
    "raw.http.request.uri.path": URI_PATH,
    "http.request.uri.query": QUERY_STRING,
    "raw.http.request.uri.query": QUERY_STRING,
    "http.host": _header("host"),
    "http.user_agent": _header("user-agent"),
    "http.referer": _header("referer"),
    "http.x_forwarded_for": _header("x-forwarded-for"),
    # The whole header, as Cloudflare sees it. AWS's Cookies component inspects
    # every name and value separately, so "auth=" would never match there.
    "http.cookie": _header("cookie"),
    "http.request.method": {"Method": {}},
}
# AWS accepts only EXACTLY string matches on these two components.
FINGERPRINT_FIELDS = {
    "cf.bot_management.ja3_hash": {"JA3Fingerprint": {"FallbackBehavior": "NO_MATCH"}},
    "cf.bot_management.ja4": {"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}},
}
# Path plus query string. AWS inspects the two separately.
URI_FIELDS = {"http.request.uri": "http.request.uri.path",
              "raw.http.request.uri": "raw.http.request.uri.path"}
COUNTRY_FIELDS = {"ip.src.country", "ip.geoip.country"}
ASN_FIELDS = {"ip.src.asnum", "ip.geoip.asnum"}

DECLINED_FIELDS = {
    "http.request.full_uri": "http.request.full_uri includes the host and the query string; "
                             "AWS WAF has no matching field",
    "raw.http.request.full_uri": "raw.http.request.full_uri includes the host and the query "
                                 "string; AWS WAF has no matching field",
}

POSITIONAL_CONSTRAINT = {
    "eq": "EXACTLY",
    "contains": "CONTAINS",
    "starts_with": "STARTS_WITH",
    "ends_with": "ENDS_WITH",
}

# Fields that every request has. AWS never matches a component that is absent.
ALWAYS_PRESENT = {"http.request.uri.path", "raw.http.request.uri.path", "http.host",
                  "http.request.method"}

# A leaf that matches every request. waf-split-by-host.py emits it when the only
# conditions of a rule are host conditions that hold for the whole WebACL.
MATCH_ALL = {"field": "", "operator": "match_all", "value": None}

# Cloudflare's country codes for Tor and "unknown". GeoMatch rejects both.
NON_ISO_COUNTRIES = {"T1", "XX"}


# ── Statement helpers ────────────────────────────────────────────────────────

def _transforms(types):
    return [{"Priority": i, "Type": t} for i, t in enumerate(types or ["NONE"])]


def _not(stmt):
    if "NotStatement" in stmt:
        return stmt["NotStatement"]["Statement"]
    return {"NotStatement": {"Statement": stmt}}


def flatten_statements(stmts, key):
    """Lift same-type nested statements: AWS rejects AND-in-AND and OR-in-OR."""
    flat = []
    for s in stmts:
        flat.extend(s[key]["Statements"] if key in s else [s])
    return flat


def _join(key, stmts):
    stmts = flatten_statements(stmts, key)
    return stmts[0] if len(stmts) == 1 else {key: {"Statements": stmts}}


def _byte_match(search, constraint, ftm, types):
    if not search:
        raise Unsupported("comparison with an empty string")
    if len(search.encode("utf-8")) > MAX_STRING_MATCH_LEN:
        raise Unsupported(f"string longer than the {MAX_STRING_MATCH_LEN}-byte AWS WAF limit")
    return {"ByteMatchStatement": {
        "SearchString": search, "PositionalConstraint": constraint,
        "FieldToMatch": ftm, "TextTransformations": _transforms(types)}}


def _regex_match(regex, ftm, types):
    if len(regex) > MAX_REGEX_LEN:
        raise Unsupported(f"regex longer than the {MAX_REGEX_LEN}-character AWS WAF limit")
    return {"RegexMatchStatement": {
        "RegexString": regex, "FieldToMatch": ftm,
        "TextTransformations": _transforms(types)}}


def _size(op, size, ftm, types=None):
    return {"SizeConstraintStatement": {
        "ComparisonOperator": op, "Size": size, "FieldToMatch": ftm,
        "TextTransformations": _transforms(types)}}


def _match_all():
    return _size("GE", 0, URI_PATH)


def _missing(marker, ctx, message, ftm):
    """A condition that never matches, for a list the backup does not contain. It is
    reported, unless the list is empty: then it matches nothing on Cloudflare either."""
    if message:
        ctx["warnings"].append(message)
    return _byte_match(marker, "EXACTLY", ftm, None)


def _missing_list(kind, name, ctx):
    return _missing(f"MISSING_{kind.upper()}_LIST", ctx, None if name in ctx["empty_lists"]
                    else f"{kind} list '${name}' not found in the backup", URI_PATH)


def placeholder_effect(stmt):
    """What a statement with a placeholder does: True = matches every request,
    False = none, None = the other conditions decide."""
    (kind, body), = stmt.items()
    if kind == "NotStatement":
        inner = placeholder_effect(body["Statement"])
        return None if inner is None else not inner
    if kind in ("AndStatement", "OrStatement"):
        parts = [placeholder_effect(s) for s in body["Statements"]]
        decides = kind == "OrStatement"
        return decides if decides in parts else None if None in parts else not decides
    if kind == "ByteMatchStatement" and body["SearchString"].startswith("MISSING_"):
        return False
    return None


# ── Patterns and text transformations ────────────────────────────────────────

def glob_to_regex(pattern, case_insensitive=True):
    """Convert a Cloudflare wildcard pattern to a regex. `*` matches any run of
    characters; `\\*` and `\\\\` are the escaped literals."""
    out = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and pattern[i+1:i+2] in ("*", "\\"):
            i += 1
            out.append("\\" + pattern[i])
        elif ch == "*":
            out.append(".*")
        elif ch in r"\.+?^${}()|[]":
            out.append("\\" + ch)
        else:
            out.append(ch)
        i += 1
    regex = "^" + "".join(out) + "$"
    return "(?i)" + regex if case_insensitive else regex


def _regex_literals(pattern):
    """The literal characters of a regex, with everything else as NUL. Shows
    whether the pattern needs a literal %, + or // (a + quantifier does not)."""
    out, i, in_class = [], 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 1
            c = pattern[i:i+1]
            out.append("\0" if c.isalnum() else c)
        elif in_class:
            in_class = c != "]"
            out.append(c if c in "%+" else "\0")
        elif c == "[":
            in_class = True
            out.append("\0")
        else:
            out.append("\0" if c in "+*?{}()|^$." else c)
        i += 1
    if re.search(r"/\{([2-9]|\d\d)", pattern):  # /{2,} needs repeated slashes, like //
        out.append("//")
    return "".join(out)


def _text_chain(field, functions, literals, ctx):
    """Text transformations (without the case one) that give AWS the same view of
    the field Cloudflare matched on."""
    decode = any(f.startswith("url_decode") for f in functions)
    if "url_decode_recursive" in functions:
        ctx["notes"].append(
            "url_decode(..., \"r\") decodes repeatedly on Cloudflare; AWS WAF decodes once, so "
            "values encoded two or more times are not matched")
    norm = ctx["url_normalization"] if field == "http.request.uri.path" else None
    if not norm:
        return ["URL_DECODE"] if decode else []
    if not decode and any("%" in s or "+" in s for s in literals):
        ctx["notes"].append(
            "the value contains a literal % or +, so it is compared with the raw path; "
            "encoded variants and ../ segments are not normalized for this condition")
        return []
    if norm == "rfc3986" and any("//" in s for s in literals):
        ctx["notes"].append(
            "the value contains //, so slashes are kept and ../ segments are not resolved "
            "for this condition")
        return ["URL_DECODE"]
    return ["URL_DECODE", "NORMALIZE_PATH_WIN" if norm == "cloudflare" else "NORMALIZE_PATH"]


def _case_mode(functions):
    """'lower', 'upper' or None for the case function wrapped around the field."""
    cases = [f for f in functions if f in ("lower", "upper")]
    if len(set(cases)) > 1:
        raise Unsupported("lower() and upper() on the same field")
    if cases and any(f.startswith("url_decode")
                     for f in functions[functions.index(cases[0]):]):
        raise Unsupported(f"url_decode() applied after {cases[0]}()")
    return cases[0] if cases else None


def _fold_literal(value, case):
    """AWS has no uppercase transformation, so upper(x) is compared in lowercase.
    A literal with lowercase letters can never equal an uppercased field."""
    if case != "upper":
        return value
    if re.search(r"[a-z]", value):
        raise Unsupported("upper() compared with a value that has lowercase letters")
    return value.lower()


# ── String conditions ────────────────────────────────────────────────────────

def _regex_condition(regex, case, ftm, chain):
    """Regex on a field. Case folding costs nothing as (?i), but that is only the
    same as lower(field) when the pattern itself has no uppercase letters."""
    if case:
        if not re.search(r"[A-Z]|\\x", regex) and len(regex) + 4 <= MAX_REGEX_LEN:
            return _regex_match(regex if regex.startswith("(?i)") else "(?i)" + regex, ftm, chain)
        chain = chain + ["LOWERCASE"]
    return _regex_match(regex, ftm, chain)


def _string_set(items, case, ftm, chain):
    """field in {...}: one ByteMatch per item, or anchored alternations when that
    needs fewer statements."""
    if len(items) <= STRING_SET_REGEX_THRESHOLD:
        types = chain + (["LOWERCASE"] if case else [])
        return _join("OrStatement", [_byte_match(i, "EXACTLY", ftm, types) for i in items])
    batches, size = [[]], 0
    for esc in (re.escape(i) for i in items):
        # ^( )$ and a possible (?i) prefix take 8 characters
        if batches[-1] and size + len(esc) + 1 > MAX_REGEX_LEN - 8:
            batches.append([])
            size = 0
        batches[-1].append(esc)
        size += len(esc) + 1
    return _join("OrStatement", [_regex_condition("^(" + "|".join(b) + ")$", case, ftm, chain)
                                 for b in batches])


def _empty_match(regex, ctx):
    """How a regex treats an empty value: "everywhere" when it finds an empty match at
    any position, so it matches every value; "yes" when it matches the empty string."""
    # Syntax that AWS accepts and Python does not; none of it affects the answer
    for old, new in ((r"\[:\^?\w+:\]", "a"), (r"\(\?<(?=[A-Za-z_])", "(?P<"), (r"\\[pP](\{\^?\w+\}|\w)", "a"),
                     (r"\\x\{\w+\}", "a"), (r"\\z", r"\\Z"), (r"\(\?U\)", "")):
        regex = re.sub(old, new, regex)
    flags = re.match(r"(\(\?[a-z]+\))?", regex).group()
    try:
        # An empty match in the middle of a text: no ^ or $ holds at position 1
        if re.compile(f"{flags}(?:{regex[len(flags):]})(?=\ue001)").match("\ue000\ue001\ue002", 1):
            return "everywhere"
        return "yes" if re.search(regex, "") else "no"
    except re.error:
        ctx["notes"].append("if this pattern can match an empty value, it does not match a "
                            "request without the header on AWS WAF")
        return "no"


def _string_statement(field, functions, operator, value, ctx):
    stmt = _present_string_statement(field, functions, operator, value, ctx)
    if operator not in ("matches", "wildcard", "strict_wildcard"):
        return stmt
    empty = _empty_match(value if operator == "matches" else glob_to_regex(value), ctx)
    if empty == "everywhere":  # AWS rejects such a regex, for example .* or a|
        return _match_all()
    if empty == "yes" and field not in ALWAYS_PRESENT:
        # A missing component is empty on Cloudflare but never matches on AWS.
        return _join("OrStatement", [stmt, _not(_size("GT", 0, FIELD_TO_MATCH[field]))])
    return stmt


def _present_string_statement(field, functions, operator, value, ctx):
    ftm = FIELD_TO_MATCH[field]
    case = _case_mode(functions)

    if operator == "ne":
        return _not(_string_statement(field, functions, "eq", value, ctx))

    if operator in ("matches", "wildcard", "strict_wildcard"):
        if not isinstance(value, str):
            raise Unsupported(f"{operator} with a non-string value")
        if operator == "matches":
            if case == "upper":
                raise Unsupported("upper() with a regular expression")
            return _regex_condition(value, case, ftm,
                                    _text_chain(field, functions, [_regex_literals(value)], ctx))
        chain = _text_chain(field, functions, [value.replace("*", "\0")], ctx)
        if operator == "wildcard":  # already case-insensitive
            return _regex_match(glob_to_regex(value), ftm, chain)
        return _regex_condition(glob_to_regex(_fold_literal(value, case), False),
                                case, ftm, chain)

    if operator == "in":
        items = value["set"] if isinstance(value, dict) and "set" in value else None
        if not items or not all(isinstance(i, str) for i in items):
            raise Unsupported(f"{field} in a set or list of this type")
        # Items can need different transformations, so group them first.
        groups, stmts = {}, []
        for item in dict.fromkeys(items):
            if item == "":
                stmts.append(_string_statement(field, functions, "eq", "", ctx))
                continue
            chain = tuple(_text_chain(field, functions, [item], ctx))
            groups.setdefault(chain, []).append(_fold_literal(item, case))
        stmts += [_string_set(g, case, ftm, list(c)) for c, g in groups.items()]
        return _join("OrStatement", stmts)

    if operator not in POSITIONAL_CONSTRAINT:
        raise Unsupported(f"operator {operator} on {field}")
    if not isinstance(value, str):
        raise Unsupported(f"{field} {operator} with a non-string value")
    if value == "" and operator == "eq":
        # A missing header is empty on Cloudflare but never matches on AWS.
        return _not(_size("GT", 0, ftm))
    types = _text_chain(field, functions, [value], ctx) + (["LOWERCASE"] if case else [])
    return _byte_match(_fold_literal(value, case), POSITIONAL_CONSTRAINT[operator], ftm, types)


def _length_statement(field, functions, operator, value, ctx):
    """len(field) op n. Written so that a missing header behaves as length 0:
    AWS size constraints never match a component that is absent."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise Unsupported("len() compared with a non-integer value")
    _case_mode(functions)
    ftm = FIELD_TO_MATCH[field]
    types = _text_chain(field, functions, [], ctx)
    if operator == "ne":
        return _not(_length_statement(field, functions, "eq", value, ctx))
    if operator == "lt":
        operator, value, negate = "ge", value, True
    elif operator == "le":
        operator, value, negate = "gt", value, True
    elif operator == "eq" and value == 0:
        operator, negate = "gt", True
    else:
        negate = False
    if operator not in ("eq", "gt", "ge") or value < 0 or (operator == "ge" and value == 0):
        raise Unsupported(f"len() {operator} {value}")
    stmt = _size(operator.upper(), value, ftm, types)
    return _not(stmt) if negate else stmt


def _uri_statement(path_field, functions, operator, value, ctx):
    """http.request.uri = path[?query]. AWS inspects the two parts separately, so
    only comparisons that split cleanly at the question mark convert."""
    if operator == "ne":
        return _not(_uri_statement(path_field, functions, "eq", value, ctx))
    if operator == "in" and isinstance(value, dict) and value.get("set"):
        return _join("OrStatement", [_uri_statement(path_field, functions, "eq", v, ctx)
                                     for v in value["set"]])
    if not isinstance(value, str) or not value:
        raise Unsupported(f"http.request.uri {operator} with this value")

    def part(field, op, text):
        return _string_statement(field, functions, op, text, ctx)

    path, mark, query = value.partition("?")
    if operator == "eq" and path:
        return _join("AndStatement", [part(path_field, "eq", path),
                                      part("http.request.uri.query", "eq", query)])
    if not mark and operator == "contains":
        return _join("OrStatement", [part(path_field, "contains", value),
                                     part("http.request.uri.query", "contains", value)])
    if not mark and operator == "starts_with":
        return part(path_field, "starts_with", value)
    raise Unsupported(f"http.request.uri {operator}"
                      + (" with a value containing ?" if mark else "")
                      + "; AWS WAF inspects the path and the query string separately")


# ── Other conditions ─────────────────────────────────────────────────────────

def _fingerprint_statement(field, operator, value):
    ftm = FINGERPRINT_FIELDS[field]
    items = value["set"] if isinstance(value, dict) and "set" in value else [value]
    if operator not in ("eq", "ne", "in") or not items \
            or not all(isinstance(i, str) for i in items):
        raise Unsupported(f"operator {operator} on {field}")
    stmt = _join("OrStatement", [_byte_match(i, "EXACTLY", ftm, None)
                                 for i in dict.fromkeys(items)])
    return _not(stmt) if operator == "ne" else stmt


def _country_statement(operator, value, ctx):
    items = value["set"] if isinstance(value, dict) and "set" in value else [value]
    if operator not in ("eq", "ne", "in") or not all(isinstance(i, str) for i in items):
        raise Unsupported(f"operator {operator} on the country field")
    codes = list(dict.fromkeys(i.upper() for i in items))
    dropped = [c for c in codes if c in NON_ISO_COUNTRIES]
    codes = [c for c in codes if c not in NON_ISO_COUNTRIES]
    if not codes or not all(re.fullmatch(r"[A-Z]{2}", c) for c in codes):
        raise Unsupported("country code(s) AWS WAF does not accept: " + ", ".join(dropped or codes))
    if dropped:
        ctx["notes"].append(f"country code(s) {', '.join(dropped)} removed from the set: "
                            f"AWS WAF has no equivalent (T1 = Tor, XX = unknown)")
    stmt = _join("OrStatement", [
        {"GeoMatchStatement": {"CountryCodes": codes[i:i+MAX_COUNTRIES_PER_STATEMENT]}}
        for i in range(0, len(codes), MAX_COUNTRIES_PER_STATEMENT)])
    return _not(stmt) if operator == "ne" else stmt


def _asn_from_list(asns):
    return _join("OrStatement", [
        {"AsnMatchStatement": {"AsnList": asns[i:i+MAX_ASN_PER_STATEMENT]}}
        for i in range(0, len(asns), MAX_ASN_PER_STATEMENT)])


def _asn_statement(operator, value, ctx):
    if operator == "in" and isinstance(value, dict) and "list" in value:
        ctx["refs"].add_asn(value["list"])
        asns = ctx["asn_lists"].get(value["list"])
        return _asn_from_list(asns) if asns else _missing_list("ASN", value["list"], ctx)
    items = value["set"] if isinstance(value, dict) and "set" in value else [value]
    if operator not in ("eq", "ne", "in") or not items \
            or not all(type(i) is int for i in items):
        raise Unsupported(f"operator {operator} on the ASN field with this value")
    stmt = _asn_from_list(items)
    return _not(stmt) if operator == "ne" else stmt


def _ip_statement(cond, ctx):
    operator, value = cond["operator"], cond["value"]

    def refs(ids):
        for lid in ids:
            ctx["refs"].add(lid)
        return _join("OrStatement", [
            {"IPSetReferenceStatement": {"ARN": {"Fn::GetAtt": [lid, "Arn"]}}} for lid in ids])

    if isinstance(value, dict) and "list" in value:
        if operator != "in":
            raise Unsupported(f"operator {operator} with an IP list")
        name = value["list"]
        ids = [i for i in (ctx["ip_list_map"].get(f"{name}-ipv4"),
                           ctx["ip_list_map"].get(f"{name}-ipv6")) if i]
        if ids:
            return refs(ids)
        if ctx["ip_list_map"].get(name) == "__asn__":
            return _asn_statement("in", value, ctx)
        return _missing_list("IP", name, ctx)

    if operator not in ("in", "eq", "ne") or value == {"set": []}:
        raise Unsupported(f"operator {operator} on ip.src")
    try:
        for addr in ip_values(value):
            to_cidrs(addr)
    except ValueError as e:
        raise Unsupported(f"ip.src value is not an address: {e}")
    ids = [i for i in (ctx["inline_ip_set_ids"].get(n) for n in cond.get("_ip_set_names", [])) if i]
    if ids:
        stmt = refs(ids)
    else:
        stmt = _missing("MISSING_INLINE_IP", ctx,
                        f"No IP sets found for inline set in rule '{ctx['rule_name']}'", URI_PATH)
    return _not(stmt) if operator == "ne" else stmt


# ── Entry points ─────────────────────────────────────────────────────────────

def leaf_to_statement(cond, ctx):
    field, operator, value = cond["field"], cond["operator"], cond["value"]
    functions = cond.get("functions", [])

    if operator == "match_all":
        return _match_all()
    if field in ("true", "false"):  # the whole expression, or a term in it
        return _match_all() if field == "true" else _not(_match_all())
    if field in DECLINED_FIELDS:
        raise Unsupported(DECLINED_FIELDS[field])

    if functions and field not in FIELD_TO_MATCH and field not in URI_FIELDS:
        raise Unsupported(f"{functions[-1]}() on {field}")
    if field == "ip.src":
        return _ip_statement(cond, ctx)
    if field in COUNTRY_FIELDS:
        return _country_statement(operator, value, ctx)
    if field in ASN_FIELDS:
        return _asn_statement(operator, value, ctx)
    if field in FINGERPRINT_FIELDS:
        return _fingerprint_statement(field, operator, value)

    if "len" in functions:
        if functions[-1] != "len" or field not in FIELD_TO_MATCH:
            raise Unsupported(f"len() on {field}")
        return _length_statement(field, functions[:-1], operator, value, ctx)
    if field in URI_FIELDS:
        return _uri_statement(URI_FIELDS[field], functions, operator, value, ctx)

    # Named hostname list: exact names, and *.example.com for all subdomains
    if field == "http.host" and operator == "in" and isinstance(value, dict) and "list" in value:
        hosts = ctx["hostname_lists"].get(value["list"])
        if hosts:
            exact = [h for h in hosts if not h.startswith("*.")]
            return _join("OrStatement", ([_string_statement(field, functions, "in", {"set": exact}, ctx)]
                                         if exact else [])
                         + [_string_statement(field, functions, "ends_with", h[1:], ctx)
                            for h in hosts if h.startswith("*.")])
        return _missing_list("hostname", value["list"], ctx)

    if field in FIELD_TO_MATCH:
        return _string_statement(field, functions, operator, value, ctx)
    raise Unsupported(f"field not supported by this converter: {field}")


def conditions_to_statement(cond, ctx):
    """Recursively convert a condition tree to AWS WAF Statement JSON."""
    op = cond.get("op")
    if op == "not":
        return _not(conditions_to_statement(cond["item"], ctx))
    if op in ("and", "or"):
        return _join("AndStatement" if op == "and" else "OrStatement",
                     [conditions_to_statement(c, ctx) for c in cond["items"]])
    return leaf_to_statement(cond, ctx)


class RefCounter:
    """Track which IP set logical IDs and ASN lists the emitted rules reference."""
    def __init__(self):
        self.referenced_ids = set()
        self.referenced_asn_lists = set()

    def add(self, logical_id):
        self.referenced_ids.add(logical_id)

    def add_asn(self, list_name):
        self.referenced_asn_lists.add(list_name)


def new_context(rule_name, url_normalization, **lists):
    return {"rule_name": rule_name, "url_normalization": url_normalization,
            "refs": RefCounter(), "warnings": [], "notes": [],
            "empty_lists": set(), "ip_list_map": {}, "asn_lists": {}, "hostname_lists": {},
            "inline_ip_set_ids": {}, **lists}


def check_leaf(leaf, url_normalization):
    """(reason or None, notes) for one leaf, without the lists of a real run."""
    ctx = new_context("", url_normalization)
    try:
        leaf_to_statement(leaf, ctx)
    except Unsupported as e:
        return str(e), []
    return None, ctx["notes"]

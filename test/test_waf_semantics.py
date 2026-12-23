#!/usr/bin/env python3
"""Semantic tests: the generated AWS statement matches the requests the
Cloudflare expression matches.

Each case is an expression and a few requests with a hand-written expected
result. Three things must agree: that expectation, the source evaluator and the
AWS evaluator (both in waf_eval.py, independent of the converter). Requests that
are known to differ on AWS carry the expected AWS result and the reason. The
completeness check at the end fails when a supported field/operator pair has no
case, so a new mapping cannot be added without one.

Run: python3 test_waf_semantics.py   (exit 0 = all pass)
"""
import importlib.util
import json
import os
import random
import re
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_SCRIPTS = os.path.join(os.path.dirname(_HERE), "converter", "scripts")
sys.path[:0] = [_SCRIPTS, _HERE]

import waf_statements as st
from waf_common import classify_convertibility, iter_leaves, unsupported_terms
from waf_eval import aws_match, request as R, source_match
from waf_expr_parser import extract_ip_sets, parse, round_trip_validate

_spec = importlib.util.spec_from_file_location("cfn", os.path.join(_SCRIPTS, "waf-generate-cfn.py"))
cfn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cfn)

FAILURES = []


def check(label, ok, detail=""):
    if not ok:
        FAILURES.append(label)
        print(f"  [FAIL] {label}  — {detail}")


HOSTS = {"hosts": ["a.example.com", "b.example.com", "*.wild.net"], "asns": [1, 2],
         "ips": ["203.0.113.0/24", "2001:db8::/32"]}
covered = set()


def nesting_ok(stmt, parent=None):
    """AWS rejects an AND directly in an AND and an OR directly in an OR."""
    (kind, body), = stmt.items()
    if kind not in ("AndStatement", "OrStatement", "NotStatement"):
        inner = body.get("ScopeDownStatement") if isinstance(body, dict) else None
        return not inner or nesting_ok(inner)
    return (kind == "NotStatement" or kind != parent) and all(nesting_ok(s, kind)
                                  for s in body.get("Statements", [body.get("Statement")]))


def convert(expr, norm="rfc3986"):
    """(tree, AWS statement, ip sets, notes) through the converter's own steps."""
    ok, tree, err = round_trip_validate(expr)
    assert ok, f"{expr}: {err}"
    bad, notes = unsupported_terms(tree, norm)
    assert not bad, f"{expr}: {bad}"
    _, pruned, _ = classify_convertibility(tree)
    ip_sets = {s["name"]: s["addresses"] for s in extract_ip_sets(tree, "rule", 1, "c1")}
    ids = {n: n for n in ip_sets}
    ip_sets["L4"], ip_sets["L6"] = [HOSTS["ips"][0]], [HOSTS["ips"][1]]
    ctx = st.new_context("rule", norm, inline_ip_set_ids=ids,
                         hostname_lists={"hosts": HOSTS["hosts"]}, asn_lists={"asns": HOSTS["asns"]},
                         ip_list_map={"ips-ipv4": "L4", "ips-ipv6": "L6", "asns": "__asn__"})
    raw = st.conditions_to_statement(pruned, ctx)
    assert not ctx["warnings"], ctx["warnings"]
    return tree, raw, cfn.simplify_statement(raw), ip_sets, notes


def case(expr, *requests, norm="rfc3986", covers=True):
    """requests: (request, expected) or (request, expected, aws_expected, reason)"""
    try:
        tree, raw, stmt, ip_sets, _ = convert(expr, norm)
    except AssertionError as e:
        return check(expr, False, str(e))
    check(f"{expr} [nesting]", nesting_ok(stmt), json.dumps(stmt))
    if covers:
        covered.update((l["field"], op) for l in iter_leaves(tree)
                       for op in [("len " if "len" in l.get("functions", []) else "") + l["operator"]])
    for req, want, *diff in requests:
        aws_want = diff[0] if diff else want
        if diff:
            assert diff[0] != want and diff[1], expr
        check(f"{expr} [source] {req}", source_match(tree, req, norm, HOSTS) == want)
        check(f"{expr} [aws] {req}", aws_match(raw, req, ip_sets) == aws_want, json.dumps(raw))
        check(f"{expr} [aws optimized] {req}", aws_match(stmt, req, ip_sets) == aws_want,
              json.dumps(stmt))


def declined(expr, *, field=None):
    try:
        bad, _ = unsupported_terms(parse(expr), "rfc3986")
    except Exception as e:  # a parse error also leaves the whole rule out
        return check(f"declined: {expr}", type(e).__name__ == "ParseError", repr(e))
    check(f"declined: {expr}", bool(bad), "converted")


T, F = True, False
print("== WAF semantics ==")

# ── Path: exact, encoded, dot segments ──
P = "http.request.uri.path"
BYPASS = [(R("/admin"), T), (R("/%61dmin"), T), (R("/x/../admin"), T), (R("/user"), F)]
case(f'{P} eq "/admin"', *BYPASS, (R("/admin/"), F))
case(f'{P} ne "/admin"', *[(r, not w) for r, w in BYPASS])
case(f'{P} in {{"/admin" "/b"}}', *BYPASS, (R("/b"), T))
case(f'{P} in {{"/admin" "/b" "/c.d" "/e"}}', *BYPASS, (R("/c.d"), T), (R("/cxd"), F))
case(f'{P} contains "dmi"', *BYPASS)
case(f'starts_with({P}, "/adm")', *BYPASS)
case(f'ends_with({P}, "min")', *BYPASS)
case(f'{P} matches "^/adm[a-z]+$"', *BYPASS)
case(f'{P} matches "^/api/v[0-9]+$"', (R("/api/v12"), T), (R("/x/../api/v1"), T), (R("/api/v"), F))
case(f'{P} wildcard "/ADM*"', *BYPASS)
case(f'{P} strict wildcard "/adm*"', *BYPASS, (R("/ADMIN"), F))
case(f'len({P}) gt 5', (R("/12345"), T), (R("/1234"), F))
case(f'len({P}) eq 3', (R("/ab"), T), (R("/abc"), F))
case(f'len({P}) ne 3', (R("/ab"), F), (R("/abc"), T))
case(f'len({P}) ge 3', (R("/ab"), T), (R("/a"), F))
case(f'len({P}) lt 3', (R("/ab"), F), (R("/a"), T))
case(f'len({P}) le 3', (R("/ab"), T), (R("/abc"), F))
# values that need the raw path, or slashes kept
case(f'{P} contains "%2f"', (R("/a%2fb"), T), (R("/a/b"), F))
case(f'{P} contains "a+b"', (R("/a+b"), T), (R("/a b"), F))
case(f'{P} matches "a\\\\+b"' .replace("\\\\", "\\"), (R("/a+b"), T), (R("/aab"), F))
case(f'{P} contains "//"', (R("/a//b"), T), (R("/a/b"), F))
# normalization off / cloudflare type
case(f'{P} eq "/admin"', (R("/admin"), T), (R("/%61dmin"), F), norm=None)
case(f'{P} eq "/admin"', (R("/x\\..\\admin"), T), (R("//admin"), T), norm="cloudflare")
# known differences, all described in docs/limitations.md
case(f'{P} contains "<"', (R("/%3Cx"), F, T, "URL_DECODE decodes every encoded character"))
case(f'{P} eq "/a/b"', (R("/a//b"), F, T, "NORMALIZE_PATH merges repeated slashes"))
case(f'{P} eq "/a/"', (R("/a/."), T, F, "NORMALIZE_PATH drops the slash after a final dot segment"))

# ── Raw path ──
RP = "raw.http.request.uri.path"
RAW = [(R("/admin"), T), (R("/%61dmin"), F), (R("/x/../admin"), F)]
for op, w in (("eq", T), ("ne", F)):
    case(f'{RP} {op} "/admin"', *[(r, x == w) for r, x in RAW])
case(f'{RP} in {{"/admin"}}', *RAW)
case(f'{RP} contains "/adm"', (R("/admin"), T), (R("/%61dmin"), F))
case(f'starts_with({RP}, "/adm")', *RAW)
case(f'ends_with({RP}, "/admin")', (R("/x/../admin"), T), (R("/%61dmin"), F))
case(f'{RP} matches "^/adm"', *RAW)
case(f'{RP} wildcard "/ADM*"', *RAW)
case(f'{RP} strict wildcard "/adm*"', *RAW)

# ── Plain string fields: same operators, missing component behaves as empty ──
def strings(field, make, *, nullable=True):
    """make(text) builds a request whose `field` is that text."""
    hit, miss = make("xAbcx"), make("other")
    none = [(make(None), F)] if nullable else []
    neg = [(make(None), T)] if nullable else []
    case(f'{field} eq "xAbcx"', (hit, T), (miss, F), *none)
    case(f'{field} ne "xAbcx"', (hit, F), (miss, T), *neg)
    case(f'{field} in {{"xAbcx" "q"}}', (hit, T), (miss, F), *none)
    case(f'{field} in {{"xAbcx" "q" "r" "s"}}', (hit, T), (miss, F), *none)
    case(f'{field} contains "Abc"', (hit, T), (miss, F), *none)
    case(f'not {field} contains "Abc"', (hit, F), (miss, T), *neg)
    case(f'starts_with({field}, "xA")', (hit, T), (miss, F), *none)
    case(f'ends_with({field}, "cx")', (hit, T), (miss, F), *none)
    case(f'{field} matches "A.c"', (hit, T), (miss, F), *none)
    case(f'{field} wildcard "xabc*"', (hit, T), (miss, F), *none)
    case(f'{field} strict wildcard "xAbc*"', (hit, T), (miss, F), *none)
    # patterns that match an empty value, so also a missing header
    for op, pat, h in (("matches", "^$", F), ("matches", "^-?$", F), ("matches", "^(xA.*)?$", T),
                       ("matches", ".*", T), ("matches", "q|", T), ("matches", "\\d*$", T), ("wildcard", "*", T),
                       ("strict wildcard", "**", T)):
        case(f'{field} {op} "{pat}"', (hit, h), (miss, pat in (".*", "q|", "*", "**", "\\d*$")),
             *([(make(None), T)] if nullable else []))
        case(f'not {field} {op} "{pat}"', (hit, not h), *([(make(None), F)] if nullable else []))
    case(f'lower({field}) eq "xabcx"', (hit, T), (miss, F), *none)
    case(f'lower({field}) matches "abc"', (hit, T), (miss, F), *none)
    case(f'lower({field}) in {{"xabcx" "q" "r" "s"}}', (hit, T), (miss, F), *none)
    case(f'upper({field}) eq "XABCX"', (hit, T), (miss, F), *none)
    case(f'upper({field}) contains "ABC"', (hit, T), (miss, F), *none)
    for op, a, b, n in (("gt 4", T, F, F), ("ge 5", T, T, F), ("lt 5", F, F, T), ("le 4", F, F, T),
                        ("eq 5", T, T, F), ("ne 5", F, F, T), ("eq 0", F, F, T), ("ne 0", T, T, F)):
        m = make("abcd") if op == "gt 4" else miss
        case(f'len({field}) {op}', (hit, a), (m, b), *([(make(None), n)] if nullable else []))


strings("http.user_agent", lambda v: R(user_agent=v))
strings("http.referer", lambda v: R(referer=v))
strings("http.x_forwarded_for", lambda v: R(x_forwarded_for=v))
strings("http.host", lambda v: R(host=v), nullable=False)
strings("http.request.method", lambda v: R(method=v), nullable=False)
strings("http.request.uri.query", lambda v: R(query=v or ""))
strings("raw.http.request.uri.query", lambda v: R(query=v or ""))
strings("http.cookie", lambda v: R(cookie=v))
case('http.user_agent eq ""', (R(user_agent=None), T), (R(user_agent=""), T), (R(), F))
case('http.user_agent ne ""', (R(user_agent=None), F), (R(user_agent=""), F), (R(), T))
case('http.user_agent in {"" "bad"}', (R(user_agent=None), T), (R(user_agent="bad"), T), (R(), F))
case('not http.cookie contains "auth="', (R(cookie="a=1; auth=abc"), F), (R(cookie="a=1"), T),
     (R(), T))
case('http.host in $hosts', (R(host="a.example.com"), T), (R(), F), (R(host="x.wild.net"), T),
     (R(host="a.b.wild.net"), T), (R(host="wild.net"), F))
case(f'{P} matches "/{{2,}}x"', (R("//x"), T), (R("/x"), F))
case('http.request.uri.query contains "a\\\\b"', (R(query="a\\b"), T), (R(query="a\\\\b"), F),
     (R(query="ab"), F))
case('http.user_agent contains "${jndi"', (R(user_agent="x${jndi:"), T), (R(), F))
case('http.user_agent contains r#"a"b"#', (R(user_agent='a"b'), T), (R(), F))
case('http.user_agent matches "a\\"b\\\\."', (R(user_agent='a"b\\z'), T), (R(user_agent='a"b'), F))

# ── url_decode ──
case('url_decode(http.request.uri.query) contains "<script"',
     (R(query="q=%3Cscript"), T), (R(query="q=x"), F))
case('lower(url_decode(http.request.uri.query)) contains "<script"',
     (R(query="q=%3CSCRIPT"), T), (R(query="q=x"), F))
case('url_decode(http.request.uri.query, "r") contains "<script"', (R(query="q=%3Cscript"), T),
     (R(query="q=%253Cscript"), T, F, "AWS decodes once, not repeatedly"))
case(f'url_decode({P}) contains "<script"', (R("/%3Cscript"), T), (R("/x"), F))

# ── URI = path?query ──
U = "http.request.uri"
for fld in (U, "raw." + U):
    case(f'{fld} contains "key"', (R("/key"), T), (R("/", "a=key"), T), (R("/", "a"), F))
    case(f'{fld} eq "/a"', (R("/a"), T), (R("/a", "b=1"), F), (R("/b"), F))
    case(f'{fld} ne "/a"', (R("/a"), F), (R("/a", "b=1"), T))
    case(f'{fld} eq "/a?b=1"', (R("/a", "b=1"), T), (R("/a"), F), (R("/a", "b=2"), F))
    case(f'{fld} in {{"/a" "/c?d"}}', (R("/a"), T), (R("/c", "d"), T), (R("/c"), F))
    case(f'starts_with({fld}, "/ad")', (R("/admin", "x"), T), (R("/", "/ad"), F))
case(f'{U} contains "admin"', (R("/%61dmin"), T))
case(f'{U} contains "a+b"', (R("/", "q=a+b"), T), (R("/a+b"), T), (R("/", "q=a b"), F))

# ── IP, country, ASN, fingerprints ──
case('ip.src eq 192.0.2.1', (R(ip="192.0.2.1"), T), (R(), F))
case('ip.src ne 192.0.2.1', (R(ip="192.0.2.1"), F), (R(), T))
case('ip.src in {192.0.2.1..192.0.2.9 2001:db8::/32}', (R(ip="192.0.2.9"), T),
     (R(ip="192.0.2.10"), F), (R(ip="2001:db8::1"), T), (R(ip="2001:db9::1"), F))
case('ip.src in {0.0.0.0/0}', (R(), T), (R(ip="::1"), F))
case('ip.src in $ips', (R(ip="203.0.113.7"), T), (R(ip="2001:db8::1"), T), (R(), F))
for fld in ("ip.src.country", "ip.geoip.country"):
    case(f'{fld} eq "CN"', (R(country="CN"), T), (R(), F))
    case(f'{fld} ne "CN"', (R(country="CN"), F), (R(), T))
    case(f'{fld} in {{"CN" "T1"}}', (R(country="CN"), T), (R(), F),
         (R(country="T1"), T, F, "AWS has no country code for Tor"))
# Syntax Python does not have; AWS rejects both as a regex, so they must become match-all
for rx in ("(?<n>a*)", "[[:^alpha:]]*"):
    got = st.conditions_to_statement(parse(f'http.user_agent matches "{rx}"'), st.new_context("r", None))
    check(f"match-all regex {rx}", "SizeConstraintStatement" in got, got)
for lst in ("ip.src in $e", "http.host in $e", "ip.src.asnum in $e"):
    ctx = st.new_context("r", None, empty_lists={"e"})
    st.conditions_to_statement(parse(lst), ctx)
    check(f"empty list is not a problem: {lst}", not ctx["warnings"], ctx["warnings"])
MANY = " ".join(f'"{a}{b}"' for a in "ABC" for b in "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
case(f'ip.src.country in {{{MANY}}}', (R(country="AA"), T), (R(country="CZ"), T), (R(country="DE"), F))
case(f'not ip.src.country in {{{MANY}}}', (R(country="CZ"), F), (R(country="DE"), T))
case(f'ip.src.asnum in {{{" ".join(map(str, range(1, 251)))}}}', (R(asn=250), T), (R(asn=251), F))
for fld in ("ip.src.asnum", "ip.geoip.asnum"):
    case(f'{fld} eq 5', (R(asn=5), T), (R(), F))
    case(f'{fld} ne 5', (R(asn=5), F), (R(), T))
    case(f'{fld} in {{5 6}}', (R(asn=6), T), (R(), F))
    case(f'{fld} in $asns', (R(asn=2), T), (R(), F))
for fld, k in (("cf.bot_management.ja3_hash", "ja3"), ("cf.bot_management.ja4", "ja4")):
    case(f'{fld} eq "aa"', (R(**{k: "aa"}), T), (R(**{k: "bb"}), F), (R(), F))
    case(f'{fld} ne "aa"', (R(**{k: "aa"}), F), (R(**{k: "bb"}), T), (R(), T))
    case(f'{fld} in {{"a" "b" "c" "d"}}', (R(**{k: "d"}), T), (R(**{k: "e"}), F), (R(), F))

# ── Logic, C-style operators, factoring, pruning ──
A, B, C = (f'http.user_agent contains "{x}"' for x in "abc")
UA = [R(user_agent=u) for u in ("", "a", "b", "c", "ab", "ac", "bc", "abc")]
for expr, fn in (
        (f"({A} and {B}) or ({A} and {C})", lambda a, b, c: a and (b or c)),
        (f"({A} && {B}) || {A}", lambda a, b, c: a),
        (f"!({A} or not {B}) and {C}", lambda a, b, c: not (a or not b) and c),
        (f"{A} and ({B} and {C})", lambda a, b, c: a and b and c),
        (f"(({A} or {B}) or {C}) or {A}", lambda a, b, c: a or b or c),
        (f"true and {A}", lambda a, b, c: a), ("true", lambda a, b, c: True),
        (f"false or {B}", lambda a, b, c: b), (f"not (true and {A})", lambda a, b, c: not a),
        (f"({A} and {B}) or ({A} and {C}) or {B}", lambda a, b, c: (a and c) or b),
        (f"not (({A} and {B}) or ({A} and {C}) or ({B} and {C}))",
         lambda a, b, c: a + b + c < 2)):
    case(expr, *[(r, bool(fn(*(x in r["headers"]["user-agent"] for x in "abc")))) for r in UA],
         covers=False)

# Random trees with redundant brackets, through parse, round trip and generation
rnd = random.Random(1)


def tree(depth):
    if depth == 0 or rnd.random() < .2:
        i = rnd.randrange(3)
        return (A, B, C)[i], lambda *v: v[i]
    if rnd.random() < .25:
        e, f = tree(depth - 1)
        return f"not ({e})", lambda *v: not f(*v)
    op, fold = rnd.choice((("and", all), ("or", any)))
    parts = [tree(depth - 1) for _ in range(rnd.choice((2, 2, 3)))]
    return f" {op} ".join(f"({e})" for e, _ in parts), lambda *v: fold(f(*v) for _, f in parts)


for _ in range(300):
    expr, fn = tree(4)
    case(expr, *[(r, bool(fn(*(x in r["headers"]["user-agent"] for x in "abc")))) for r in UA],
         covers=False)

BOT = "cf.bot_management.score lt 30"
def pruned(expr, keep):
    """Pruning is documented, not fixed: AWS gets the expression without the bot term."""
    _, want, _ = classify_convertibility(parse(expr))
    check(f"pruned: {expr}", want == (parse(keep) if keep else None), want)
pruned(f"{A} and {BOT}", A)
pruned(f"{A} or {BOT}", A)
pruned(f"not ({A} and {BOT})", f"not {A}")
pruned(f"not ({A} or {BOT})", f"not {A}")
pruned(f"{B} and ({A} or {BOT})", B)
pruned(BOT, None)

# ── Declined: the whole rule is left out ──
for expr in ('http.request.full_uri contains "a"', 'http.request.body.size gt 100',
             'http.unknown eq "a"', f'{A} and http.request.full_uri contains "x"',
             f'{BOT} and (http.unknown eq "a" or {A})', f"{A} xor {B}", f"{A} ^^ {B}",
             'http.request.uri matches "^/a"', 'http.request.uri wildcard "/a*"',
             'http.request.uri contains "a?b"', 'ip.src.country eq "T1"', 'ip.src.asnum gt 5',
             'upper(http.host) eq "a.com"', 'upper(http.host) matches "A"',
             'cf.bot_management.ja3_hash contains "a"', 'http.host contains ""',
             'http.request.uri.path.extension eq "php"', 'len(http.host) ge 0',
             'http.user_agent in $hosts', 'url_decode(lower(http.host)) eq "a"',
             'http.user_agent matches "' + "a" * 201 + '"', 'some_flag', 'http.request.body.raw contains "a"',
             'concat(http.host, "a") eq "b"', 'http.host contains "a\\x41"'):
    declined(expr)

# ── --force-split: every domain's WebACL against the original rule ──
RULES = [
    'http.host eq "x.ex.com"',
    'http.host eq "x.ex.com" or (http.host eq "y.ex.com" and http.request.uri.path eq "/a")',
    'http.host wildcard "*.ex.com" and http.request.uri.path eq "/a"',
    'http.host in $hosts and http.request.uri.path eq "/a"',
    'http.host in $missing and http.request.uri.path eq "/a"',
    'http.host ne "x.ex.com" and http.host contains "ex.com" and http.request.uri.path eq "/a"',
    '(http.host eq "x.ex.com" and http.request.uri.path eq "/a") or (http.host ne "x.ex.com" and '
    'http.request.uri.path eq "/b")',
    'not (http.host contains "x." or http.host contains "y.")',
    'not http.host eq "x.ex.com" and http.request.uri.path eq "/a"',
    'lower(http.host) matches "^x" and http.request.uri.path eq "/a"',
    'http.request.uri.path eq "/a"',
    'http.host eq "nowhere.com"',
    'http.host contains "ex" and ip.src in {192.0.2.1}',
    'true', '(http.host eq "x.ex.com" or http.host eq "y.ex.com") or http.request.uri.path eq "/b"',
]
DOMAINS = ["x.ex.com", "y.ex.com", "other.net", "*.wild.com"]


def write(path, result):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump({"success": True, "result": result}, f)


def pipeline(td, custom, rate=(), *flags, dns=DOMAINS, extra=None):
    z = os.path.join(td, "cfg", "z", "t")
    write(f"{z}/WAF-Custom-Rules.txt", {"rules": custom})
    write(f"{z}/Rate-limits.txt", {"rules": list(rate)})
    write(f"{z}/DNS.txt", [{"name": d, "type": "A", "proxied": True} for d in dns])
    for name, body in (extra or {}).items():
        write(f"{z}/{name}", body)
    out = os.path.join(td, "out" + "".join(flags))
    r = subprocess.run(["bash", os.path.join(_SCRIPTS, "waf-pipeline.sh"), os.path.join(td, "cfg"),
                        out, *flags], capture_output=True, text=True)
    return out, r.returncode, r.stdout + r.stderr


def rule(name, expr, action="block", **kw):
    return {"description": name, "action": action, "enabled": True, "expression": expr, **kw}


LIMIT = {"requests_per_period": 100, "period": 60, "characteristics": ["ip.src", "cf.colo.id"]}
with tempfile.TemporaryDirectory() as td:
    out, rc, log = pipeline(
        td, [rule(f"c{i}", e) for i, e in enumerate(RULES)],
        [rule(f"r{i}", e, ratelimit=LIMIT) for i, e in enumerate(RULES)], "--force-split",
        extra={"IP-Lists.txt": [{"name": "hosts", "kind": "hostname", "num_items": 2}],
               "List-Items-hostname-hosts.txt": [{"hostname": {"url_hostname": "x.ex.com"}},
                                                 {"hostname": {"url_hostname": "other.net"}}]})
    check("--force-split pipeline exits 0", rc == 0, log[-1500:])
    if rc == 0:
        res = json.load(open(f"{out}/waf-cloudformation.readable.json"))["Resources"]
        sets = {k: v["Properties"]["Addresses"] for k, v in res.items() if v["Type"].endswith("IPSet")}
        rules_of = {}
        for r in res.values():
            if r["Type"].endswith("IPSet"):
                continue
            acl = r["Properties"]["Name"].split("-")[0]
            for x in r["Properties"]["Rules"]:
                check(f"nesting of {acl} {x['Name']}", nesting_ok(x["Statement"]), json.dumps(x))
            rules_of.setdefault(acl, {}).update({x["Name"]: x["Statement"]
                                                 for x in r["Properties"]["Rules"]})
        lists = {"hosts": ["x.ex.com", "other.net"], "missing": []}
        for d in DOMAINS:
            acl = rules_of[cfn.sanitize_webacl_name(d)]
            for i, e in enumerate(RULES):
                for path in ("/a", "/b"):
                    for ip in ("192.0.2.1", "198.51.100.1"):
                        host = d.replace("*", "x")
                        req = R(path, host=host, ip=ip)
                        want = source_match(parse(e), req, lists=lists)
                        s = acl.get(f"c{i}")
                        check(f"split {d} {path} {ip}: {e}",
                              (s is not None and aws_match(s, req, sets)) == want, json.dumps(s))
                        s = acl.get(f"r{i}")
                        down = s and s["RateBasedStatement"].get("ScopeDownStatement")
                        got = s is not None and (down is None or aws_match(down, req, sets))
                        check(f"split rate {d} {path} {ip}: {e}", got == want, json.dumps(s))
        check("resource names are valid", all(re.fullmatch(r"[\w-]{1,128}", v["Properties"]["Name"])
                                             for v in res.values()))
        check("a rule no domain can match is reported", "'c11' matches no proxied domain" in log
              or "c11" not in rules_of["x_ex_com"], log)

# ── Completeness: every supported (field, operator) pair has a case ──
OPS = ["eq", "ne", "in", "contains", "starts_with", "ends_with", "matches", "wildcard",
       "strict_wildcard"] + ["len " + o for o in ("eq", "ne", "gt", "ge", "lt", "le")]
SAMPLES = ["Ab", {"set": ["AB"]}, {"set": [1]}, 1, {"ip": "1.2.3.4"}, {"set": [{"ip": "1.2.3.4"}]}]
fields = (set(st.FIELD_TO_MATCH) | set(st.FINGERPRINT_FIELDS) | set(st.URI_FIELDS)
          | st.COUNTRY_FIELDS | st.ASN_FIELDS | {"ip.src"})
supported = {(f, op) for f in fields for op in OPS for v in SAMPLES
             if st.check_leaf({"field": f, "operator": op.removeprefix("len "), "value": v,
                               "functions": ["len"] if op.startswith("len ") else []},
                              "rfc3986")[0] is None}
# The raw path shares its code path with http.request.uri.path; only the transformations differ.
missing = {(f, op) for f, op in supported - covered
           if not (f == RP and op.startswith("len "))}
check("every supported field/operator pair has a semantic case", not missing, sorted(missing))
check("no case covers a pair the converter does not support", covered <= supported,
      sorted(covered - supported))

print(f"{len(supported)} field/operator pairs covered")
if FAILURES:
    print(f"FAILED: {len(FAILURES)} check(s)")
    sys.exit(1)
print("All semantic checks passed.")

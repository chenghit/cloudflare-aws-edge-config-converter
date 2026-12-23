"""Test-only evaluators for the WAF semantic tests: does a request match?

`source_match` reads the parsed Cloudflare condition tree, `aws_match` reads an
AWS WAF statement. They share no code or tables with the converter on purpose:
the AWS side is written from the AWS WAF Developer Guide, so that a wrong mapping
in the converter cannot also be wrong here. Pipeline code must not import this.

A request is a dict: path (raw, as sent), query, headers (lowercase names),
method, ip, country, asn, ja3, ja4. A missing key means the component is absent.
"""
import ipaddress
import json
import posixpath
import re
import urllib.parse


def request(path="/", query="", ip="198.51.100.1", method="GET", country="US",
            asn=64500, ja3=None, ja4=None, **headers):
    hdrs = {"host": "www.example.com", "user_agent": "test"}
    hdrs.update(headers)
    return {"path": path, "query": query, "ip": ip, "method": method, "country": country,
            "asn": asn, "ja3": ja3, "ja4": ja4,
            "headers": {k.replace("_", "-"): v for k, v in hdrs.items() if v is not None}}


# ── Cloudflare side ──────────────────────────────────────────────────────────

def _remove_dots(path):
    out = []
    parts = path.split("/")
    for i, p in enumerate(parts):
        if p == "..":
            if len(out) > 1:
                out.pop()
        elif p != ".":
            out.append(p)
        if p in (".", "..") and i == len(parts) - 1:
            out.append("")
    return "/".join(out)


def cf_path(raw, norm):
    """URL normalization types from the Cloudflare docs."""
    if norm is None:
        return raw
    if norm == "cloudflare":
        raw = re.sub(r"/+", "/", raw.replace("\\", "/"))
    raw = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m[1], 16))
                 if re.match(r"[A-Za-z0-9\-._~]", chr(int(m[1], 16))) else m[0], raw)
    return _remove_dots(raw)


def _cf_field(field, req, norm):
    h = req["headers"]
    raw_field, field = field.startswith("raw."), field.removeprefix("raw.")
    path = req["path"] if raw_field else cf_path(req["path"], norm)
    uri = path + ("?" + req["query"] if req["query"] else "")
    return {
        "http.request.uri.path": path, "http.request.uri.query": req["query"],
        "http.request.uri": uri, "http.request.method": req["method"],
        "http.host": h.get("host", ""), "http.user_agent": h.get("user-agent", ""),
        "http.referer": h.get("referer", ""), "http.cookie": h.get("cookie", ""),
        "http.x_forwarded_for": h.get("x-forwarded-for", ""),
        "ip.src": req["ip"], "ip.src.country": req["country"], "ip.geoip.country": req["country"],
        "ip.src.asnum": req["asn"], "ip.geoip.asnum": req["asn"],
        "cf.bot_management.ja3_hash": req["ja3"] or "", "cf.bot_management.ja4": req["ja4"] or "",
    }[field]


def _cf_function(name, v):
    if name == "lower":
        return v.lower()
    if name == "upper":
        return v.upper()
    if name == "len":
        return len(v.encode())
    if name == "url_decode":
        return urllib.parse.unquote_plus(v)
    if name == "url_decode_recursive":
        while urllib.parse.unquote_plus(v) != v:
            v = urllib.parse.unquote_plus(v)
        return v
    raise AssertionError(name)


def _in_range(ip, text):
    ip = ipaddress.ip_address(ip)
    if ".." in text:
        lo, hi = map(ipaddress.ip_address, text.split(".."))
        return ip.version == lo.version and lo <= ip <= hi
    return ip in ipaddress.ip_network(text, strict=False)


def source_match(cond, req, norm="rfc3986", lists=None):
    op = cond.get("op")
    if op == "not":
        return not source_match(cond["item"], req, norm, lists)
    if op in ("and", "or"):
        return (all if op == "and" else any)(source_match(c, req, norm, lists)
                                             for c in cond["items"])
    if cond["field"] in ("true", "false"):
        return cond["field"] == "true"
    have = _cf_field(cond["field"], req, norm)
    for fn in cond.get("functions", []):
        have = _cf_function(fn, have)
    want, operator = cond["value"], cond["operator"]

    def equal(v):
        if cond["field"] == "ip.src":
            return _in_range(have, v["ip"] if isinstance(v, dict) else v)
        if isinstance(want, dict) and "list" in want and str(v).startswith("*."):  # wildcard item: subdomains only
            return have.endswith(v[1:])
        return have == v

    if operator == "in":
        return any(equal(v) for v in (want["set"] if "set" in want else lists[want["list"]]))
    if operator == "wildcard":
        rx = ".*".join(re.escape(p) for p in want.split("*"))
        return bool(re.fullmatch(rx, have, re.I))
    return {
        "eq": lambda: equal(want), "ne": lambda: not equal(want),
        "contains": lambda: want in have,
        "starts_with": lambda: have.startswith(want), "ends_with": lambda: have.endswith(want),
        "matches": lambda: bool(re.search(want, have)),
        "strict_wildcard": lambda: bool(re.fullmatch(
            ".*".join(re.escape(p) for p in want.split("*")), have)),
        "gt": lambda: have > want, "ge": lambda: have >= want,
        "lt": lambda: have < want, "le": lambda: have <= want,
    }[operator]()


# ── AWS side ─────────────────────────────────────────────────────────────────

def _aws_component(ftm, req):
    """The inspected strings, or None when the component is absent."""
    kind, arg = next(iter(ftm.items()))
    if kind == "UriPath":
        return req["path"]
    if kind == "QueryString":
        return req["query"]
    if kind == "Method":
        return req["method"]
    if kind == "SingleHeader":
        return req["headers"].get(arg["Name"].lower())
    if kind in ("JA3Fingerprint", "JA4Fingerprint"):
        assert arg == {"FallbackBehavior": "NO_MATCH"}
        return req["ja3" if kind[2] == "3" else "ja4"]
    raise AssertionError(f"component not covered by the test evaluator: {kind}")


def _aws_transform(kind, v):
    if kind == "NONE":
        return v
    if kind == "LOWERCASE":
        return v.lower()
    if kind == "URL_DECODE":
        return urllib.parse.unquote_plus(v)
    if kind in ("NORMALIZE_PATH", "NORMALIZE_PATH_WIN"):
        if kind.endswith("WIN"):
            v = v.replace("\\", "/")
        lead = "/" if v.startswith("/") else ""
        n = posixpath.normpath(lead + v.lstrip("/")) if v else v
        ends_dir = v.endswith("/") and n != "/"
        return n + ("/" if ends_dir else "")
    raise AssertionError(kind)


def aws_match(stmt, req, ip_sets):
    (kind, b), = stmt.items()
    if kind == "AndStatement":
        assert len(b["Statements"]) > 1
        return all(aws_match(s, req, ip_sets) for s in b["Statements"])
    if kind == "OrStatement":
        assert len(b["Statements"]) > 1
        return any(aws_match(s, req, ip_sets) for s in b["Statements"])
    if kind == "NotStatement":
        return not aws_match(b["Statement"], req, ip_sets)
    if kind == "GeoMatchStatement":
        assert not {"T1", "XX"} & set(b["CountryCodes"]) and len(b["CountryCodes"]) <= 50
        return req["country"] in b["CountryCodes"]
    if kind == "AsnMatchStatement":
        assert len(b["AsnList"]) <= 100
        return req["asn"] in b["AsnList"]
    if kind == "IPSetReferenceStatement":
        ip = ipaddress.ip_address(req["ip"])
        nets = [ipaddress.ip_network(a) for a in ip_sets[b["ARN"]["Fn::GetAtt"][0]]]
        assert all(n.prefixlen for n in nets), "AWS IP sets reject /0"
        return any(ip in n for n in nets)

    v = _aws_component(b["FieldToMatch"], req)
    if v is None:
        return False
    tts = b["TextTransformations"]
    assert [t["Priority"] for t in tts] == list(range(len(tts)))
    for t in tts:
        v = _aws_transform(t["Type"], v)
    if kind == "SizeConstraintStatement":
        n, size = len(v.encode()), b["Size"]
        return {"EQ": n == size, "NE": n != size, "GT": n > size, "GE": n >= size,
                "LT": n < size, "LE": n <= size}[b["ComparisonOperator"]]
    if kind == "RegexMatchStatement":
        assert len(b["RegexString"]) <= 200
        # AWS rejects a regex that finds an empty match anywhere (.* or a|)
        assert re.search(r"[$^]", b["RegexString"]) or not re.search(b["RegexString"], "")
        return bool(re.search(b["RegexString"], v))
    if kind == "ByteMatchStatement":
        s = b["SearchString"]
        assert 0 < len(s.encode()) <= 200
        pc = b["PositionalConstraint"]
        if next(iter(b["FieldToMatch"])).startswith("JA"):
            assert pc == "EXACTLY"
        return {"EXACTLY": v == s, "CONTAINS": s in v, "STARTS_WITH": v.startswith(s),
                "ENDS_WITH": v.endswith(s)}[pc]
    raise AssertionError(f"statement not covered by the test evaluator: {json.dumps(stmt)}")

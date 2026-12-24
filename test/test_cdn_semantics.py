#!/usr/bin/env python3
"""Compare what Cloudflare does with what the generated CloudFront config does.

Each check is a Cloudflare rule, a request, and the result Cloudflare gives (from
its docs, written by hand). The full CDN pipeline converts the rule. The request
then goes through the generated output: viewer protocol policy, behavior choice,
the attached function (run in node with a KeyValueStore stub), and the cache key.

Not covered: anything only real CloudFront can show, such as runtime limits.

Run: python3 test/test_cdn_semantics.py [name ...]   (exit 0 = all pass)
Optional names select configs from CONFIGS. Needs node. Without it the test is
skipped, or fails if CDN_REQUIRE_NODE is set.
"""
import glob
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(_REPO, "converter", "scripts")
WORK = tempfile.mkdtemp(prefix="cdn-semantics-")
BYPASS = "x-cf-cache-bypass"
SWITCH = "cloudflare_default_caching"
MANAGED_ORP = {"216adef6-5c7f-47e4-b989-5492eafa07d3": "allViewer",
               "b689b0a8-53d0-40ab-baf2-68738e2966ac": "allExcept host"}
CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"

FAILURES = []


def check(label, fn):
    """fn returns (ok, detail). A crash in the pipeline or the function is a failure."""
    try:
        ok, detail = fn()
    except Exception as e:
        ok, detail = False, f"{type(e).__name__}: {e}"
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    if not ok:
        FAILURES.append(label)
        print(f"           {detail}")


# ---- Cloudflare backup -------------------------------------------------------

FILES = {"redirect": "Redirect-Rules", "rewrite": "URL-Rewrite-Rules", "config": "Configuration-Rules",
         "cache": "Cache-Rules", "reqh": "Request-Header-Transform",
         "resph": "Response-Header-Transform", "error": "Custom-Error-Rules", "origin": "Origin-Rules"}


def rule(name, expr, params, action):
    return {"id": name, "description": name, "enabled": True, "expression": expr,
            "action": action, "action_parameters": params}


def redirect(name, expr, value=None, dynamic=None, keep_query=False):
    target = {"expression": dynamic} if dynamic else {"value": value}
    return rule(name, expr, {"from_value": {"status_code": 301, "preserve_query_string": keep_query,
                                            "target_url": target}}, "redirect")


def rewrite(name, expr, **uri):
    return rule(name, expr, {"uri": uri}, "rewrite")


def set_header(name, expr, header, value):
    return rule(name, expr, {"headers": {header: {"operation": "set", "value": value}}}, "rewrite")


def remove_header(name, expr, header):
    return rule(name, expr, {"headers": {header: {"operation": "remove"}}}, "rewrite")


def origin_rule(name, expr, host=None, **params):
    return rule(name, expr, {**({"origin": {"host": host}} if host else {}), **params}, "route")


def cache(name, expr, on, ttl=None, **params):
    params["cache"] = on
    if ttl:
        params["edge_ttl"] = {"mode": "override_origin", "default": ttl}
    return rule(name, expr, params, "set_cache_settings")


def bulk(*items):
    return [{"id": s, "redirect": {"source_url": s, "target_url": t, "status_code": 301, **opt}}
            for s, t, opt in items]


def bulk_rules(**lists):
    return {"phase": "http_request_redirect", "rules": [
        {**rule(f"use {n}", f"http.request.full_uri in ${n}",
                {"from_list": {"name": n, "key": "http.request.full_uri"}}, "redirect"), "enabled": on}
        for n, on in lists.items()]}


def convert(name, rules=None, hosts=("www.ex.com",), dns_only=(), account=None, zone=None, origin="origin.other.net"):
    root = os.path.join(WORK, name)
    cfg, out = os.path.join(root, "cfg"), os.path.join(root, "out")
    cdn = os.path.join(out, "cloudflare-to-aws-cdn")
    files = {"ex.com/{}/DNS": [{"id": h, "name": h, "type": "CNAME", "content": origin,
                                "proxied": h not in dns_only} for h in (*hosts, *dns_only)]}
    files.update({"ex.com/{}/" + FILES[k]: {"rules": v} for k, v in (rules or {}).items()})
    files.update({"ex.com/{}/" + k: v for k, v in (zone or {}).items()})
    files.update({"account/{}/" + k: v for k, v in (account or {}).items()})
    os.makedirs(os.path.join(cfg, "account", "2026-01-01 00-00-00"))
    for path, result in files.items():
        path = os.path.join(cfg, path.format("2026-01-01 00-00-00") + ".txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump({"success": True, "errors": [], "messages": [], "result": result}, f)
    os.makedirs(out)
    env = {**os.environ, "PATH": os.path.join(WORK, "bin") + os.pathsep + os.environ["PATH"]}
    steps = [["bash", "cdn-init.sh", out], ["python3", "cdn-parse-dns.py", cfg, cdn],
             ["python3", "cdn-preprocess.py", cfg, cdn]]
    steps += [["python3", s, cdn] for s in (
        "cdn-validate-chunk.py", "cdn-finalize.py", "cdn-validate-final.py", "cdn-generate-shared-policies.py",
        "cdn-generate-tf-scaffold.py", "cdn-generate-tests.py", "cdn-generate-js.py", "cdn-validate-js.py")]
    steps.append(["python3", "generate-report.py", out])
    for exe, script, *args in steps:
        p = subprocess.run([exe, os.path.join(SCRIPTS, script), *args], capture_output=True, text=True, env=env)
        if p.returncode:
            return Output(cdn, f"{script} rc={p.returncode}: {(p.stdout + p.stderr).strip()[-300:]}")
    return Output(cdn)


# ---- Generated CloudFront config ---------------------------------------------

def read(*path):
    with open(os.path.join(*path)) as f:
        return f.read()


def attr(text, key):
    m = re.search(rf"^\s*{key}\s*=\s*(.+?)\s*$", text, re.M)
    return m.group(1).strip('"') if m else None


def block(text, kind, name):
    """Body of a top-level Terraform block, e.g. resource "kind" "name" { ... }."""
    m = re.search(rf'^\w+ "{kind}" "{re.escape(name)}" \{{\n(.*?)^\}}', text, re.M | re.S)
    return m.group(1) if m else ""


def pick(expr, switch):
    """Resolve `var.cloudflare_default_caching ? a : b`. Other values are returned as they are."""
    m = re.match(rf"\(?\s*var\.{SWITCH}\s*\?\s*(.+?)\s:\s(.+?)\)?$", expr or "", re.S)
    return (m.group(1) if switch else m.group(2)).strip().strip('"') if m else expr


def as_regex(pattern):
    return "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)


def choose(settings, key, value):
    """A policy's cookie or query string choice: the part of `value` ({name: x}) that it selects."""
    behavior = attr(settings, key) or "none"
    items = re.findall(r'"([^"]+)"', (re.search(r"items\s*=\s*\[(.*?)\]", settings, re.S) or [""])[0])
    if behavior == "whitelist":
        return {k: v for k, v in value.items() if k in items}
    if behavior == "allExcept":
        return {k: v for k, v in value.items() if k not in items}
    return dict(value) if behavior == "all" else {}


def header_config(policy):
    m = re.search(r"headers_config \{(.*?)\n    ?\}|headers_config \{(.*?)\n  \}", policy, re.S)
    text = m.group(0) if m else ""
    items = re.findall(r'"([^"]+)"', (re.search(r"items\s*=\s*\[(.*?)\]", text, re.S) or [""])[0])
    return attr(text, "header_behavior") or "none", [i.lower() for i in items]


class Output:
    def __init__(self, cdn, error=None):
        self.cdn, self.error = cdn, error
        self.tf = os.path.join(cdn, "terraform")

    def ready(self):
        if self.error:
            raise RuntimeError(self.error)

    def domain(self, host):
        """Folder of the distribution that serves host. An exact alias wins over a wildcard."""
        self.ready()
        found = []
        for d in glob.glob(os.path.join(self.tf, "domains", "*")):
            for alias in re.findall(r'"([^"]+)"', attr(read(d, "main.tf"), "aliases")):
                if alias == host or alias.startswith("*.") and host.split(".", 1)[1] == alias[2:]:
                    found.append((alias != host, d))
        return min(found)[1]

    def policy(self, kind, ref):
        name = re.search(r"\.(\w+)\.id$", ref or "")
        return block(read(self.tf, "shared", "policies.tf"), kind, name.group(1)) if name else ""

    def behavior(self, host, path, switch=True):
        main = read(self.domain(host), "main.tf")
        ordered = re.search(r"^  ordered_cache_behaviors = \[\n(.*?)^  \]", main, re.M | re.S)
        blocks = re.split(r"^    \{\n", ordered.group(1), flags=re.M)[1:] if ordered else []
        text = next((b for b in blocks if re.fullmatch(as_regex(attr(b, "path_pattern")), path)), None)
        prefix = "" if text else "default_"
        text = text or re.sub(r"^  ordered_cache_behaviors = \[\n.*?^  \]", "", main, flags=re.M | re.S)
        assoc = re.search(rf"^\s*{prefix}function_associations\s*=(.*?\])\s*(?=\n)", text, re.M | re.S)
        assoc = assoc.group(1) if assoc else ""
        runs = "viewer-request" in assoc and (switch or f"var.{SWITCH}" not in assoc)
        get = lambda k: pick(attr(text, prefix + k), switch)
        origin_id = re.escape(get("target_origin_id"))
        origin = re.search(rf'origin_id\s*=\s*"{origin_id}"\n\s*domain_name\s*=\s*"([^"]+)"', main).group(1)
        return {"origin": origin, "viewer": get("viewer_protocol_policy"), "cache": get("cache_policy_id"),
                "orp": get("origin_request_policy_id"), "rhp": get("response_headers_policy_id"),
                "function": runs, "response_function": "viewer-response" in assoc}

    def function(self, host, event="viewer_request"):
        """(code, KeyValueStore data or None if no store is attached) of a viewer function."""
        folder = self.domain(host)
        text = read(folder, "functions.tf")
        arn = attr(text, event + "_arn")
        ref, name = re.search(r"aws_cloudfront_function\.(\S+?)\.arn", arn), None
        if arn.startswith("data."):
            name = attr(block(text, "aws_cloudfront_function", ref.group(1)), "name")
            folder = os.path.join(self.tf, "shared")
            text = read(folder, "functions.tf")
            body = next(b for b in re.findall(r'^resource "aws_cloudfront_function".*?^\}', text, re.M | re.S)
                        if attr(b, "name") == name)
        else:
            body = block(text, "aws_cloudfront_function", ref.group(1))
        code = read(folder, re.search(r"path\.module\}/([^\"]+)", body).group(1))
        store = re.search(r"key_value_store_associations\s*=\s*\[\s*(\S+?)\s*\]", body)
        if not store:
            return code, None
        shared = re.search(r"cf_shared_kvs_\w+?(?=\.|_arn|\b)", store.group(1) + text)
        data = os.path.join(folder, "kvs-data.json")
        if shared:
            named = f"kvs-data-{shared.group(0).replace('_', '-')}.json"
            data = os.path.join(self.tf, "shared", named)
            if not os.path.exists(data):
                data = os.path.join(self.tf, "shared", "kvs-data.json")
        return code, {e["key"]: e["value"] for e in json.loads(read(data))["data"]}

    def origin_protocol(self, host="www.ex.com"):
        return attr(read(self.domain(host), "main.tf"), "protocol_policy")

    def report(self):
        self.ready()
        text = read(os.path.dirname(self.cdn), "migration-report.html").split("</style>")[-1]
        return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text)))


# ---- Run a request -----------------------------------------------------------

STUB = """
const __o=[], __d=%s;
const cf={kvs(){ if(!__d) throw new Error('"cloudfront.kvs" module is not configured');
  return {get:async k=>{ if(k in __d) return __d[k]; throw new Error('KeyNotFound') }, exists:async k=>k in __d} },
  updateRequestOrigin(o){ __o.push(o) }};
%s
const __e=%s, __raw=__e.request.raw || undefined; delete __e.request.raw;
__e.request.rawQueryString=()=>__raw;   // undefined without a query, tested on CloudFront
handler(__e).then(r=>console.log(JSON.stringify({r,o:__o}))).catch(e=>console.log(JSON.stringify({error:String(e)})));
"""
_seq = [0]


def pairs(request_qs):
    return [(k, x["value"]) for k, v in request_qs.items() for x in v.get("multiValue", [v])]


def run_function(out, host, event_type, **event):
    code, store = out.function(host, event_type.replace("-", "_"))
    code = re.sub(r"^import (\w+) from '(\w+)';",
                  lambda m: "" if m.group(2) == "cloudfront" else f"const {m.group(1)}=require('{m.group(2)}');",
                  code, flags=re.M)
    _seq[0] += 1
    qs = event["request"]["querystring"]
    event["request"] = {**event["request"], "raw": event["request"].get("raw") or (
        qs if isinstance(qs, str) else "&".join(k + "=" + v if v else k for k, v in pairs(qs))) or None}
    event = {"version": "1.0", "context": {"eventType": event_type, "requestId": f"req-{_seq[0]}"}, **event}
    p = subprocess.run(["node", "-e", STUB % (json.dumps(store), code, json.dumps(event))],
                       capture_output=True, text=True)
    if p.returncode or not p.stdout:
        raise RuntimeError("function: " + next((l for l in p.stderr.splitlines() if re.match(r"\w*Error", l)), p.stderr))
    result = json.loads(p.stdout)
    if "error" in result:
        raise RuntimeError("function: " + result["error"])
    if {"cookie", "set-cookie"} & set(result["r"].get("headers", {})):
        raise RuntimeError("function: CloudFront rejects cookies in `headers`, they belong in `cookies`")
    return result["r"], result["o"]


def apply_policy(out, b, response):
    """The response headers policy of the behavior. It also runs on error responses."""
    policy = out.policy("aws_cloudfront_response_headers_policy", b["rhp"])
    section = lambda n: (re.search(rf"  {n}_config \{{(.*?)\n  \}}", policy, re.S) or ["", ""])[1]
    removed = [h.lower() for h in re.findall(r'header\s*=\s*"([^"]+)"', section("remove_headers"))]
    added = re.findall(r'header\s*=\s*"([^"]+)"\s*value\s*=\s*"([^"]*)"\s*override\s*=\s*true', section("custom_headers"))
    return {**response, "cookies": {} if "set-cookie" in removed else response.get("cookies", {}),
            "headers": {**{k: v for k, v in response["headers"].items() if k not in removed},
                        **{k.lower(): {"value": v} for k, v in added}}}


def respond(out, url, status=200, headers=None, cookies=None, method="GET", request_cookies=None, **request):
    """(headers, cookies) the visitor gets when the origin answers with these."""
    u = urlsplit(url)
    b = out.behavior(u.netloc, u.path)
    event = {"method": method, "uri": u.path, "querystring": {},
             "cookies": {k: {"value": v} for k, v in (request_cookies or {}).items()},
             "headers": {"host": {"value": u.netloc}, **{k: {"value": v} for k, v in request.items()}}}

    def by_function(r):
        # A viewer-response function doesn't run on origin errors.
        if not b["response_function"] or status >= 400:
            return r
        return run_function(out, u.netloc, "viewer-response", viewer={"ip": "192.0.2.1"}, request=event, response=r)[0]

    if b["function"]:
        event, _ = run_function(out, u.netloc, "viewer-request", viewer={"ip": "192.0.2.1"}, request=event)
    start = {"statusCode": status, "headers": {k: {"value": v} for k, v in (headers or {}).items()},
             "cookies": {k: {"value": v} for k, v in (cookies or {}).items()}}
    # CloudFront applies the policy first (tested).
    r = by_function(apply_policy(out, b, start))
    return tuple({k: v["value"] for k, v in r.get(part, {}).items()} for part in ("headers", "cookies"))


def send(out, url, headers=None, cookies=None, method="GET", ip="192.0.2.1", country="US", device="desktop",
         switch=True):
    """What CloudFront does with the request: a redirect, or an origin request with its cache settings."""
    u = urlsplit(url)
    host, path = u.netloc, u.path or "/"
    b = out.behavior(host, path, switch)
    if u.scheme == "http" and b["viewer"] == "redirect-to-https":
        return {"status": 301 if method in ("GET", "HEAD") else 307, "location": "https" + url[4:]}
    cache_policy = out.policy("aws_cloudfront_cache_policy", b["cache"])
    orp = out.policy("aws_cloudfront_origin_request_policy", b["orp"])
    query = {}
    for part in filter(None, u.query.split("&")):
        k, _, v = part.partition("=")
        query.setdefault(k, []).append({"value": v})
    # CloudFront adds its geo headers only when a policy of this behavior names them.
    geo = {"cloudfront-viewer-country": country,
           **{f"cloudfront-is-{d}-viewer": str(d == device).lower() for d in ("desktop", "mobile", "tablet", "smarttv")}}
    named = header_config(cache_policy)[1] + header_config(orp)[1]
    req_headers = {"host": host, **(headers or {}), **{k: v for k, v in geo.items() if k in named}}
    request = {"method": method, "uri": path, "headers": {k: {"value": v} for k, v in req_headers.items()},
               "raw": u.query, "querystring": {k: {**v[0], **({"multiValue": v} if len(v) > 1 else {})} for k, v in query.items()},
               "cookies": {k: {"value": v} for k, v in (cookies or {}).items()}}
    origins = []
    if b["function"]:
        request, origins = run_function(out, host, "viewer-request", viewer={"ip": ip}, request=request)
        if "statusCode" in request:
            return {"status": request["statusCode"], "location": request["headers"]["location"]["value"]}
    response = apply_policy(out, b, {"statusCode": 200, "headers": {}})
    if b["response_function"]:
        response, _ = run_function(out, host, "viewer-response", viewer={"ip": ip}, request=request, response=response)
    response_headers = {k: v["value"] for k, v in response["headers"].items()}
    qs = request["querystring"]
    if isinstance(qs, str):   # the runtime accepts a string too
        qs = {k: {"value": v} for k, _, v in (x.partition("=") for x in qs.split("&") if x)}
    qs = pairs(qs)
    got = {k: v["value"] for k, v in request["headers"].items()}
    section = lambda n: (re.search(rf"{n}_config \{{(.*?)\n    \}}", cache_policy, re.S) or ["", ""])[1]
    grouped = {k: [v for n, v in qs if n == k] for k, _ in qs}
    key = json.dumps([out.domain(host), request["uri"],
                      sorted(choose(section("query_strings"), "query_string_behavior", grouped).items()),
                      sorted((h, got[h]) for h in header_config(cache_policy)[1] if h in got),
                      sorted(choose(section("cookies"), "cookie_behavior", request["cookies"]).items())])
    ttl = {k: int(attr(cache_policy, k + "_ttl") or 0) for k in ("min", "default", "max")}
    if not cache_policy and b["cache"] != CACHING_DISABLED:
        raise RuntimeError(f"unknown cache policy {b['cache']}")
    return {"uri": request["uri"] + ("?" + "&".join(k + "=" + v if v else k for k, v in qs) if qs else ""),
            "headers": got, "origins": origins, "key": key, "ttl": ttl,
            "cookies": {k: v["value"] for k, v in request["cookies"].items()}, "response_headers": response_headers}


# ---- Checks --------------------------------------------------------------

W = "https://www.ex.com"


def goes_to(label, name, url, want, **kw):
    """want: a redirect Location ("https://..."), or the URI sent to the origin ("/...")."""
    def fn():
        r = send(OUT[name], url, **kw)
        got = r.get("location") or r["uri"]
        return got == want, f"{url}: Cloudflare {want}, CloudFront {got}"
    check(label, fn)


def cached(label, name, a, b, want, max_age=None, **kw):
    """Does the second request get the cached response of the first? want: False, or the TTL in seconds.
    a and b are (url, options for send). max_age is the origin's Cache-Control."""
    def fn():
        x, y = (send(OUT[name], W + u, **opt, **kw) for u, opt in (a, b))
        t = x["ttl"]
        ttl = t["default"] if max_age is None else min(max(max_age, t["min"]), t["max"])
        got = ttl if x["key"] == y["key"] and ttl else False
        return got == want and type(got) is type(want), f"{a} then {b}: Cloudflare {want}, CloudFront {got}"
    check(label, fn)


def same(url, **opt):
    return (url, opt), (url, opt)


def has_header(label, name, url, header, want, **kw):
    def fn():
        got = send(OUT[name], url, **kw)["headers"].get(header)
        return got == want, f"{url}: {header} should be {want!r}, is {got!r}"
    check(label, fn)


def reaches(label, name, url, host, host_header=None, **kw):
    """The origin that gets the request, and its Host header (None: not checked)."""
    def fn():
        r, override = send(OUT[name], url, **kw), {}
        for o in r["origins"]:      # a second call clears the first
            override = o
        got = override.get("domainName", OUT[name].behavior(urlsplit(url).netloc, urlsplit(url).path)["origin"])
        sent = override.get("hostHeader", r["headers"]["host"])
        return got == host and sent == (host_header or sent), f"{url}: should be {host}, Host {host_header}; is {got}, Host {sent}"
    check(label, fn)


def not_reported(label, name, word):
    # Not in the lists of what isn't converted. The cookie risk names converted Cache Rules too.
    def fn():
        text = OUT[name].report()
        return word not in text[text.rindex("Settings that were not converted"):], f"{word} is in the report"
    check(label, fn)


def reported(label, name, *words):
    """At least one of the words is in the migration report."""
    def fn():
        text = OUT[name].report()
        return any(re.search(w, text) for w in words), f"none of {words} in the report"
    check(label, fn)


def equals(label, fn, want):
    def run():
        got = fn()
        return got == want, f"should be {want!r}, is {got!r}"
    check(label, run)


T = "https://t.ex.net"
CONFIGS = {
    "plain": dict(),
    "blog_rewrite": dict(rules={"rewrite": [
        rewrite("blog", 'starts_with(http.request.uri.path, "/blog/")',
                path={"expression": 'concat("/content", http.request.uri.path)'})]}),
    "bypass": dict(rules={"cache": [
        cache("sid", 'http.cookie contains "sid="', False),
        cache("preview", 'http.request.uri.query contains "preview="', False),
        cache("static", 'starts_with(http.request.uri.path, "/static/")', True, 3600)]}),
    "bulk_two": dict(hosts=("a.ex.com", "b.ex.com"), account={
        "Bulk-Redirect-Rules": bulk_rules(l1=True),
        "List-Items-redirect-l1": bulk(("a.ex.com/x", T + "/a", {}), ("b.ex.com/x", T + "/b", {}))}),
    "bulk_three": dict(hosts=("a.x.ex.com", "b.x.ex.com", "c.ex.com"), account={
        "Bulk-Redirect-Rules": bulk_rules(l1=True),
        "List-Items-redirect-l1": bulk(("x.ex.com/x", T + "/ab", {"include_subdomains": True}),
                                       ("c.ex.com/y", T + "/c", {}))}),
    "regex_slash": dict(rules={"redirect": [
        redirect("slash", r'http.request.uri.path matches r"^\/blog\/"', T + "/blog")]}),
    "strings": dict(rules={"redirect": [
        redirect("dot", r'http.request.uri.path matches "^/old/.*\\.php$"', T + "/php"),
        redirect("case", 'http.request.uri.path matches "^/Old$"', T + "/case"),
        redirect("quote", r'http.user_agent contains "a\"b"', T + "/quote"),
        redirect("group", 'http.request.uri.path eq "/rx"',
                 dynamic=r'regex_replace(http.request.uri.path, "^/(\\w+)$", "https://t.ex.net/${1}")'),
        redirect("wild", 'http.request.uri.path wildcard "/Docs/*"', T + "/wild"),
        redirect("strict", 'http.request.uri.path strict wildcard "/Help/*"', T + "/strict")]}),
    "to_https": dict(rules={"redirect": [
        redirect("https", 'http.request.full_uri wildcard "http://www.ex.com/*"',
                 dynamic='wildcard_replace(http.request.full_uri, "http://*", "https://${1}")')]}),
    "to_https_ssl": dict(rules={"redirect": [
        redirect("notssl", "not ssl", dynamic='concat("https://", http.host, http.request.uri)')]}),
    "http_promo": dict(rules={"redirect": [
        redirect("promo-rule", 'http.request.full_uri wildcard "http://www.ex.com/t/*"', T + "/promo")]}),
    "hosts": dict(hosts=("shop-a.ex.com", "www.ex.com", "ex.com"), rules={"redirect": [
        redirect("shop", 'http.host wildcard "shop-*.ex.com"', T + "/shop"),
        redirect("sub", 'http.host wildcard "*.ex.com" and http.request.uri.path eq "/s"', T + "/sub"),
        redirect("gone-rule", 'http.host eq "gone.ex.com"', T + "/gone")]}),
    "wildcard_dns": dict(hosts=("*.ex.com",), rules={"redirect": [
        redirect("eq", 'http.host eq "shop.ex.com"', T + "/shop"),
        redirect("ne", 'http.host ne "b.ex.com" and http.request.uri.path eq "/x"', T + "/x")]}),
    "uri": dict(rules={"redirect": [
        redirect("contains", 'http.request.uri contains "promo=1"', T + "/promo"),
        redirect("concat", 'http.request.uri.path eq "/old"', dynamic='concat("https://t.ex.net", http.request.uri)'),
        redirect("k", 'http.request.full_uri wildcard "https://www.ex.com/k?id=*"', T + "/k"),
        redirect("z", 'http.request.full_uri wildcard "https://www.ex.com/z"', T + "/z")]}),
    "bulk": dict(account={
        "Bulk-Redirect-Rules": bulk_rules(l1=True, off=False),
        "List-Items-redirect-l1": bulk(
            ("www.ex.com/a", T + "/a", {}), ("https://www.ex.com/s", T + "/s", {}), ("WWW.Ex.com/up", T + "/up", {}),
            ("www.ex.com", T + "/home", {}), ("www.ex.com/q", T + "/?from=old", {"preserve_query_string": True}),
            ("www.ex.com/dir/", T + "/d/", {"subpath_matching": True, "preserve_path_suffix": True})),
        "List-Items-redirect-off": bulk(("www.ex.com/off", T + "/off", {})),
        "List-Items-redirect-unused": bulk(("www.ex.com/unused", T + "/unused", {}))}),
    "bulk_old_backup": dict(account={
        "Bulk-Redirect-Rules": [{"id": "1", "name": "default", "kind": "root", "phase": "http_request_redirect"}],
        "List-Items-redirect-l1": bulk(("www.ex.com/a", T + "/a", {}))}),
    "keep_query": dict(rules={"redirect": [
        redirect("blog", 'http.request.full_uri wildcard "http*://www.ex.com/blog/*"', keep_query=True,
                 dynamic='wildcard_replace(http.request.full_uri, "http*://www.ex.com/blog/*", "https://t.ex.net/${2}")')]}),
    "eu": dict(rules={"redirect": [redirect("eu", "ip.src.is_in_european_union", T + "/eu")]}),
    "continent": dict(rules={"redirect": [redirect("eu", 'ip.src.continent eq "EU"', T + "/eu")]}),
    "ssl_flexible": dict(zone={"SSL": {"id": "ssl", "value": "flexible"}}),
    "ssl_strict": dict(zone={"SSL": {"id": "ssl", "value": "strict"}}),
    "s3_website": dict(origin="www.ex.com.s3-website-us-east-1.amazonaws.com"),
    "extension": dict(rules={"redirect": [
        redirect("jpg", 'http.request.uri.path.extension in {"jpg"}', T + "/jpg"),
        redirect("none", 'http.request.uri.path.extension eq ""', T + "/none")]}),
    "ssl_rule": dict(rules={"config": [rule("ssl", 'http.host eq "www.ex.com"', {"ssl": "strict"}, "set_config")]}),
    "security_headers": dict(zone={"Managed-Transforms": {
        "managed_request_headers": [], "managed_response_headers": [{"id": "add_security_headers", "enabled": True}]}}),
    "or_branch": dict(rules={"redirect": [
        redirect("bot-rule", 'http.request.uri.path eq "/a" or cf.bot_management.score lt 30', T + "/a")]}),
    "original_values": dict(rules={
        "rewrite": [rewrite("a", 'starts_with(http.request.uri.path, "/a/")', path={"value": "/b/1"}),
                    rewrite("b", 'starts_with(http.request.uri.path, "/b/")', path={"value": "/c"})],
        "reqh": [set_header("ua", 'http.user_agent contains "Mobile"', "User-Agent", "proxy"),
                 set_header("mobile", 'http.user_agent contains "Mobile"', "X-Mobile", "1")]}),
    "between_phases": dict(rules={
        "rewrite": [rewrite("q", 'starts_with(http.request.uri.path, "/old/")',
                            path={"value": "/new.css"}, query={"value": "src=old"})],
        "reqh": [set_header("src", 'http.request.uri.query contains "src=old"', "X-Src", "1")],
        "cache": [cache("src-bypass", 'http.request.uri.query contains "src=old"', False)]}),
    "no_header": dict(rules={
        "redirect": [redirect("ne", 'http.request.uri.path eq "/r" and http.referer ne "https://ok.ex.net/"', T + "/r")],
        "reqh": [set_header("empty", 'http.referer eq ""', "X-No-Referer", "1")]}),
    "rewrite_cache": dict(rules={
        "rewrite": [rewrite("blog-rewrite", 'http.request.uri.path eq "/blog/1"', path={"value": "/content/blog/1"})],
        "cache": [cache("content-cache", 'starts_with(http.request.uri.path, "/content/")', True, 3600)]}),
    "or_other_host": dict(hosts=("www.ex.com", "b.ex.com"), rules={
        "redirect": [redirect("or-bot", 'http.host eq "b.ex.com" or cf.bot_management.score lt 30', T + "/b"),
                     redirect("or-http", '(http.host eq "b.ex.com" and http.request.method eq "POST") or not ssl', T + "/h")],
        "cache": [cache("or-cache", 'http.host eq "b.ex.com" or cf.bot_management.score lt 30', False)]}),
    "or_two_headers": dict(hosts=("www.ex.com", "b.ex.com"), rules={"reqh": [
        rule("two", 'http.host eq "b.ex.com" or cf.bot_management.score lt 30',
             {"headers": {"X-A": {"operation": "set", "value": "1"}, "X-B": {"operation": "add", "value": "1"}}}, "rewrite")]}),
    "origins": dict(rules={"origin": [
        origin_rule("port", "true", origin={"port": 8443}),
        origin_rule("a", 'starts_with(http.request.uri.path, "/a")', "a.ex.net", host_header="a.ex.net"),
        origin_rule("ab", 'starts_with(http.request.uri.path, "/ab")', "b.ex.net"),
        origin_rule("c", 'starts_with(http.request.uri.path, "/c")', host_header="c.ex.net")]}),
    "s3_origins": dict(origin="bucket.s3.us-east-1.amazonaws.com", rules={"origin": [
        origin_rule("api", 'starts_with(http.request.uri.path, "/api/")', "api.ex.net", host_header="api.ex.net"),
        origin_rule("v2", 'starts_with(http.request.uri.path, "/api/v2/")', "v2.ex.net", host_header="v2.ex.net"),
        origin_rule("beta-rule", 'http.cookie contains "beta"', "beta.ex.net")]}),
    "connector": dict(rules={"origin": [origin_rule("beta", 'http.cookie contains "beta"', "beta.ex.net")]}, zone={
        "Cloud-Connector-Rules": [{"id": "files", "description": "files", "enabled": True, "provider": "aws_s3",
                                   "expression": 'starts_with(http.request.uri.path, "/files/")',
                                   "parameters": {"host": "bucket.s3.us-east-1.amazonaws.com"}}]}),
    "key_headers": dict(rules={"cache": [
        cache("k", 'starts_with(http.request.uri.path, "/api/")', True, cache_key={"custom_key": {
            "header": {"include": ["authorization", "accept-language"]}, "user": {"lang": True}}})]}),
    "nested_or": dict(rules={"redirect": [
        redirect("nested", 'http.request.method eq "GET" and (not ssl or http.request.uri.path eq "/x")', T + "/x")]}),
    "rewrite_bypass": dict(rules={
        "rewrite": [rewrite("img", 'starts_with(http.request.uri.path, "/img/")',
                            path={"expression": 'concat("/api", http.request.uri.path)'}),
                    rewrite("app", 'starts_with(http.request.uri.path, "/app/")', path={"value": "/account"})],
        "cache": [cache("img-cache", 'starts_with(http.request.uri.path, "/img/")', True),
                  cache("app-cache", 'starts_with(http.request.uri.path, "/app/")', True),
                  cache("api", 'starts_with(http.request.uri.path, "/api/")', False)]}),
    "cache_true": dict(rules={"cache": [
        cache("api", 'starts_with(http.request.uri.path, "/api/")', True),
        cache("json", 'ends_with(http.request.uri.path, ".json") and http.request.method eq "GET"', True),
        cache("strict", 'starts_with(http.request.uri.path, "/strict/")', True, edge_ttl={"mode": "bypass_by_default"})]}),
    "cache_key": dict(rules={"cache": [
        cache(n, f'starts_with(http.request.uri.path, "/{n}/")', True, cache_key=key) for n, key in {
            "cookie": {"custom_key": {"cookie": {"include": ["lang"]}}},
            "has_cookie": {"custom_key": {"cookie": {"check_presence": ["vip"]}}},
            "header": {"custom_key": {"header": {"contains": {"x-plan": ["gold"]}}}},
            "geo": {"custom_key": {"user": {"geo": True}}},
            "lang": {"custom_key": {"user": {"lang": True}}},
            "device": {"cache_by_device_type": True},
        }.items()]}),
    "response_uri": dict(rules={"resph": [
        set_header("q", 'http.request.uri contains "q=1"', "X-Q", "1"),
        set_header("full", 'http.request.full_uri contains "?q=1"', "X-Full", "1"),
        set_header("path", 'http.request.uri.path eq "/a"', "X-Path", "1")]}),
    "cookie_headers": dict(rules={
        "reqh": [remove_header("req", 'starts_with(http.request.uri.path, "/static/")', "Cookie"),
                 set_header("later", 'http.cookie contains "sid="', "X-Sid", "1")],
        "cache": [cache("all", "true", True), cache("sid", 'http.cookie contains "sid="', False)]}),
    "cookie_value": dict(rules={"redirect": [
        redirect("value", 'http.request.uri.path eq "/value"', dynamic=f'concat("{T}/?c=", http.cookie)')]}),
    "remove_response": dict(rules={"resph": [
        remove_header("powered", "true", "X-Powered-By"),
        remove_header("cookies", 'starts_with(http.request.uri.path, "/static/")', "Set-Cookie"),
        remove_header("cond", 'http.referer contains "partner"', "Set-Cookie"),
        remove_header("x-a", "true", "X-A"), set_header("x-a-set", 'http.request.uri.path eq "/set"', "X-A", "new"),
        set_header("x-b-set", 'http.request.uri.path eq "/set"', "X-B", "new"), remove_header("x-b", "true", "X-B")]}),
    "set_cookie": dict(rules={"resph": [
        set_header("sc", 'http.request.uri.path eq "/set"', "Set-Cookie", "a=b; Path=/; Secure")]}),
    "static_headers": dict(rules={"resph": [
        set_header("env", "true", "X-Env", "prod"), set_header("docs", 'http.request.uri.path eq "/docs"', "X-Env", "docs"),
        set_header("agent", 'http.referer contains "partner"', "X-Partner", "1")]},
        zone={"Managed-Transforms": {"managed_request_headers": [], "managed_response_headers": [
            {"id": "remove_x-powered-by_header", "enabled": True}]}}),
    "rewritten_headers": dict(rules={
        "rewrite": [rewrite("blog", 'starts_with(http.request.uri.path, "/blog/")', path={"value": "/api/x"}),
                    rewrite("home", 'http.request.uri.path eq "/"', path={"value": "/index.html"})],
        "resph": [remove_header("a", 'starts_with(http.request.uri.path, "/api/")', "X-A"),
                  set_header("b", 'starts_with(http.request.uri.path, "/api/")', "X-B", "1"),
                  remove_header("c", 'starts_with(http.request.uri.path, "/blog/")', "X-C"),
                  set_header("robots", 'http.request.uri.path eq "/index.html"', "X-Robots-Tag", "noindex"),
                  set_header("frame", 'http.request.uri.path eq "/index.html"', "X-Frame-Options", "DENY"),
                  set_header("docs", 'starts_with(http.request.uri.path, "/docs/")', "X-Docs", "1")]}),
    "raw_query": dict(rules={"redirect": [
        redirect("exact", 'http.request.uri.query eq "z=1&2=x&flag"', T + "/exact"),
        redirect("keep", 'http.request.uri.path eq "/keep"', T + "/n", keep_query=True)]}),
    "wildcard_error": dict(hosts=("*.ex.com",), rules={"error": [
        rule("e503", "http.response.code eq 503", {"status_code": 200}, "serve_error")]}),
    "wildcard_and_www": dict(hosts=("*.ex.com", "www.ex.com"), dns_only=("mail.ex.com",), rules={
        "config": [rule("ssl-www", 'http.host eq "www.ex.com"', {"ssl": "flexible"}, "set_config")],
        "cache": [cache("static-www", 'http.host eq "www.ex.com" and starts_with(http.request.uri.path, "/static/")', True, 3600)],
        "redirect": [redirect("mail-rule", 'http.host eq "mail.ex.com"', T + "/mail"),
                     redirect("shop-rule", 'http.host eq "shop.ex.com"', T + "/shop")]}),
    "fragment": dict(
        rules={"redirect": [redirect("f", 'http.request.uri.path eq "/f"', T + "/d#sec", keep_query=True)]},
        account={"Bulk-Redirect-Rules": bulk_rules(l1=True),
                 "List-Items-redirect-l1": bulk(("www.ex.com/g", T + "/d?x=1#sec", {"preserve_query_string": True}))}),
    "s3_country": dict(origin="bucket.s3.us-east-1.amazonaws.com", rules={"redirect": [
        redirect("cn", 'ip.src.country eq "CN"', T + "/cn")]}),
}


def checks_plain():
    n = "plain"
    cached("1 HTML is not cached by default", n, *same("/account"), False)
    cached("1 HTML is not cached with max-age either", n, *same("/account"), False, max_age=600)
    cached("1 JSON is not cached", n, *same("/api/data.json"), False)
    cached("control: static file is cached for 2 hours", n, *same("/app.js"), 7200)
    cached("control: robots.txt is cached", n, *same("/robots.txt"), 7200)
    cached("control: upper-case extension is cached", n, *same("/A.JPG"), 7200)
    cached("1 max-age of a year is kept", n, *same("/app.js"), 31536000, max_age=31536000)
    cached("1 /app.js?v=1 and ?v=2 are two files", n, ("/app.js?v=1", {}), ("/app.js?v=2", {}), False)
    cached("1 request with Authorization is not cached", n, *same("/app.js", headers={"authorization": "Basic x"}), False)
    cached("control: a visitor can't set the bypass header", n, ("/app.js", {"headers": {BYPASS: "x"}}), ("/app.js", {}), 7200)
    equals("1 the domain has the caching switch",
           lambda: f'variable "{SWITCH}"' in read(OUT[n].domain("www.ex.com"), "main.tf"), True)
    cached("1 switch off: HTML without Cache-Control is not cached", n, *same("/account"), False, switch=False)
    cached("control: switch off: the origin's max-age decides", n, *same("/account"), 600, max_age=600, switch=False)
    equals("control: switch off: no function runs",
           lambda: OUT[n].behavior("www.ex.com", "/account", switch=False)["function"], False)


def checks_blog_rewrite():
    n = "blog_rewrite"
    goes_to("control: rewrite", n, W + "/blog/a", "/content/blog/a")
    cached("1 HTML on a rewrite's path is not cached", n, *same("/blog/a"), False)
    cached("control: static file on a rewrite's path is cached", n, *same("/blog/a.css"), 7200)


def checks_bypass():
    n, sid = "bypass", {"cookies": {"sid": "abc"}}
    cached("2 first bypass rule still works", n, *same("/app.js", **sid), False)
    cached("control: last bypass rule works", n, *same("/app.js?preview=1"), False)
    cached("control: no bypass rule matches", n, *same("/app.js"), 7200)
    cached("2 later cache rule wins over bypass", n, *same("/static/a.html?preview=1"), 3600)
    cached("control: a visitor can't set the bypass header", n, ("/app.js", {"headers": {BYPASS: "x"}}), ("/app.js", {}), 7200)
    cached("1 cache rule path keeps the query string in the key", n,
           ("/static/a?q=1", {}), ("/static/a?q=2", {}), False)


def checks_bulk_hosts():
    goes_to("3 two hosts, two tables: a", "bulk_two", "https://a.ex.com/x", T + "/a")
    goes_to("3 two hosts, two tables: b", "bulk_two", "https://b.ex.com/x", T + "/b")
    goes_to("3 two hosts, two tables: other pages", "bulk_two", "https://a.ex.com/", "/")
    goes_to("control: three hosts, shared table", "bulk_three", "https://a.x.ex.com/x", T + "/ab")
    goes_to("3 three hosts, own table", "bulk_three", "https://c.ex.com/y", T + "/c")


def checks_strings():
    goes_to(r"4 regex with \/", "regex_slash", W + "/blog/1", T + "/blog")
    goes_to(r"4 regex with \/, no match", "regex_slash", W + "/other", "/other")
    n = "strings"
    goes_to(r"4 \\. in a quoted string", n, W + "/old/index.php", T + "/php")
    goes_to("control: the dot is literal", n, W + "/old/indexXphp", "/old/indexXphp")
    goes_to("control: regex, same case", n, W + "/Old", T + "/case")
    goes_to("4 regex is case-sensitive", n, W + "/old", "/old")
    goes_to(r"4 \" in a quoted string", n, W + "/", T + "/quote", headers={"user-agent": 'x a"b'})
    goes_to(r"4 \\w in regex_replace", n, W + "/rx", T + "/rx")
    goes_to("control: wildcard ignores case", n, W + "/docs/a", T + "/wild")
    goes_to("control: strict wildcard, same case", n, W + "/Help/a", T + "/strict")
    goes_to("control: strict wildcard is case-sensitive", n, W + "/help/a", "/help/a")


def checks_https():
    for n in ("to_https", "to_https_ssl"):
        goes_to(f"5 {n}: HTTPS request isn't redirected", n, W + "/s/1?a=2", "/s/1?a=2")
        goes_to(f"control: {n}: HTTP request is redirected", n, "http://www.ex.com/s/1?a=2", W + "/s/1?a=2")
        reported(f"5 {n}: rule is converted", n, "All settings were converted")
    goes_to("5 other http:// rule doesn't change HTTPS", "http_promo", W + "/t/1", "/t/1")
    reported("5 other http:// rule is reported", "http_promo", "promo-rule")
    goes_to("13 ssl rule: visitors still go to HTTPS", "ssl_rule", "http://www.ex.com/", W + "/")


def checks_hosts():
    n = "hosts"
    goes_to("6 shop-* matches shop-a", n, "https://shop-a.ex.com/", T + "/shop")
    goes_to("control: shop-* doesn't match www", n, W + "/", "/")
    goes_to("control: *.ex.com matches www", n, W + "/s", T + "/sub")
    goes_to("6 *.ex.com doesn't match ex.com", n, "https://ex.com/s", "/s")
    reported("6 rule for no known domain is reported", n, "gone-rule")
    n = "wildcard_dns"
    goes_to("6 wildcard DNS: eq, that host", n, "https://shop.ex.com/", T + "/shop")
    goes_to("control: wildcard DNS: eq, other host", n, "https://a.ex.com/", "/")
    goes_to("6 wildcard DNS: ne, excluded host", n, "https://b.ex.com/x", "/x")
    goes_to("control: wildcard DNS: ne, other host", n, "https://a.ex.com/x", T + "/x")
    names = r'(?:variable|resource "\w+"|data "\w+"|module|output) "([^"]*)"'
    equals("6 wildcard DNS: no * in Terraform names",
           lambda: [x for f in ("main.tf", "functions.tf", "outputs.tf")
                    for x in re.findall(names, read(OUT[n].domain("a.ex.com"), f)) if "*" in x], [])


def checks_uri():
    n = "uri"
    goes_to("7 condition on uri sees the query", n, W + "/p?promo=1", T + "/promo")
    goes_to("7 target with uri keeps the query", n, W + "/old?id=5", T + "/old?id=5")
    goes_to("control: target with uri, no query", n, W + "/old", T + "/old")
    goes_to("7 full_uri pattern with a query", n, W + "/k?id=9", T + "/k")
    goes_to("control: full_uri without a query", n, W + "/z", T + "/z")
    goes_to("7 full_uri doesn't ignore the query", n, W + "/z?a=1", "/z?a=1")


def checks_bulk():
    n = "bulk"
    goes_to("control: bulk redirect", n, W + "/a", T + "/a")
    goes_to("8 source with https://", n, W + "/s", T + "/s")
    goes_to("8 source with an upper-case host", n, W + "/up", T + "/up")
    goes_to("8 source without a path", n, W + "/", T + "/home")
    goes_to("8 disabled list", n, W + "/off", "/off")
    goes_to("8 list that no rule uses", n, W + "/unused", "/unused")
    goes_to("9 bulk target's query is replaced", n, W + "/q?q=1", T + "/?q=1")

    def subpath():
        got = [send(OUT[n], W + p).get("location") for p in ("/dir/", "/dir/x")]
        return got == [T + "/d/", T + "/d/x"] or got == [None, None] and "/dir/" in OUT[n].report(), f"got {got}"
    check("8 subpath item is converted in full, or reported", subpath)
    reported("8 old backup: list state is reported as not read", "bulk_old_backup", r"(?i)not read|未读取")
    goes_to("9 query isn't repeated", "keep_query", W + "/blog/hello?page=2", T + "/hello?page=2")


def checks_geo():
    for n in ("eu", "continent"):
        goes_to(f"10 {n}: visitor in Germany", n, W + "/", T + "/eu", country="DE")
        goes_to(f"10 {n}: visitor in the US", n, W + "/", "/", country="US")
    goes_to("17 S3 origin: visitor in China", "s3_country", W + "/", T + "/cn", country="CN")
    goes_to("control: S3 origin: visitor in the US", "s3_country", W + "/", "/", country="US")

    def host_forwarded():
        o = OUT["s3_country"]
        ref = o.behavior("www.ex.com", "/")["orp"]
        kind, items = header_config(o.policy("aws_cloudfront_origin_request_policy", ref))
        return (MANAGED_ORP.get(ref) or kind) in ("allViewer", "allViewerAndWhitelistCloudFront") or \
            kind == "whitelist" and "host" in items
    equals("control: S3 origin: Host isn't forwarded", host_forwarded, False)


def checks_origin():
    equals("11 SSL mode flexible: HTTP to the origin", lambda: OUT["ssl_flexible"].origin_protocol(), "http-only")
    equals("control: SSL mode strict: HTTPS to the origin", lambda: OUT["ssl_strict"].origin_protocol(), "https-only")
    equals("11 S3 website origin: HTTP", lambda: OUT["s3_website"].origin_protocol(), "http-only")
    reported("11 old backup: SSL mode is reported as not read", "plain", r"(?i)not read|未读取")


def checks_extension():
    n = "extension"
    goes_to("control: /a.jpg", n, W + "/a.jpg", T + "/jpg")
    goes_to("12 /A.JPG", n, W + "/A.JPG", T + "/jpg")
    goes_to("12 no extension", n, W + "/page", T + "/none")
    goes_to("12 dot in a folder name", n, W + "/v1.2/page", T + "/none")
    goes_to("control: other extension", n, W + "/a.txt", "/a.txt")


def checks_not_exact():
    def headers():
        o = OUT["security_headers"]
        text = o.policy("aws_cloudfront_response_headers_policy", o.behavior("www.ex.com", "/")["rhp"])
        names = {"content_type_options": "nosniff", "frame_options": "frame", "referrer_policy": "referrer",
                 "xss_protection": "xss"}
        missing = [k for k in names if k not in text.lower().replace("-", "_")]
        return missing
    equals("13 the security headers Cloudflare adds", headers, [])
    reported("13 Expect-CT is mentioned if it isn't added", "security_headers", "(?i)expect-ct")
    goes_to("control: the branch that converts", "or_branch", W + "/a", T + "/a")
    reported("13 dropped OR branch is reported", "or_branch", "bot-rule")


def checks_values():
    n, phone = "original_values", {"headers": {"user-agent": "Mobile"}}
    goes_to("14 second rewrite uses the original path", n, W + "/a/1", "/b/1")
    goes_to("control: second rewrite alone", n, W + "/b/9", "/c")
    has_header("control: first header rule", n, W + "/", "user-agent", "proxy", **phone)
    has_header("14 second header rule uses the original header", n, W + "/", "x-mobile", "1", **phone)
    n = "between_phases"
    goes_to("control: path and query rewrite", n, W + "/old/1", "/new.css?src=old")
    has_header("14 header rule sees the rewritten query", n, W + "/old/1", "x-src", "1")
    cached("14 cache rule sees the rewritten query", n, *same("/old/1"), False)
    n = "no_header"
    goes_to("15 missing header: ne", n, W + "/r", T + "/r")
    goes_to("control: header present: ne", n, W + "/r", "/r", headers={"referer": "https://ok.ex.net/"})
    has_header('15 missing header: eq ""', n, W + "/", "x-no-referer", "1")
    has_header('control: header present: eq ""', n, W + "/", "x-no-referer", None, headers={"referer": "https://ok.ex.net/"})
    cached("control: cache rule on its own path", "rewrite_cache", *same("/content/x"), 3600)
    reported("16 cache rule for a rewritten path is reported", "rewrite_cache", "blog-rewrite", "content-cache")


def checks_or():
    n = "or_other_host"
    goes_to("6 or: branch for another host", n, W + "/a", "/a")
    goes_to("6 or: branch for this host", n, "https://b.ex.com/a", T + "/b")
    cached("6 or: cache rule for another host", n, *same("/a.js"), 7200)
    reported("6 or: the dropped branch is reported", n, "or-bot")
    n = "nested_or"
    goes_to("5 http:// in a nested or: other branch works", n, W + "/x", T + "/x")
    goes_to("5 http:// in a nested or: no match", n, W + "/y", "/y")
    reported("5 http:// in a nested or: branch is reported", n, "nested")


def checks_origins():
    n = "or_two_headers"
    has_header("6 or: header rule for this host", n, "https://b.ex.com/", "x-a", "1")
    has_header("6 or: header rule for another host", n, W + "/", "x-a", None)
    n = "origins"
    reaches("control: origin rule, host and Host header", n, W + "/a/1", "a.ex.net", "a.ex.net")
    reaches("origin rules: the later host wins, the earlier Host header stays", n, W + "/ab/1", "b.ex.net", "a.ex.net")
    reaches("origin rules: Host header only", n, W + "/c", "origin.other.net", "c.ex.net")
    equals("origin rules: the port of another rule stays",
           lambda: send(OUT[n], W + "/a/1")["origins"][-1]["customOriginConfig"]["port"], 8443)
    n = "s3_origins"
    reaches("control: S3 origin", n, W + "/a", "bucket.s3.us-east-1.amazonaws.com")
    reaches("S3 origin: path to another host", n, W + "/api/1", "api.ex.net", "api.ex.net")
    reaches("S3 origin: longer path to a third host", n, W + "/api/v2/1", "v2.ex.net", "v2.ex.net")
    equals("S3 origin: the other host gets all visitor headers",
           lambda: [MANAGED_ORP.get(OUT[n].behavior("www.ex.com", p)["orp"]) for p in ("/api/1", "/api/v2/1")], ["allViewer"] * 2)
    reported("S3 origin: rule without a path is reported", n, "beta-rule")
    n = "connector"
    reaches("cloud connector to S3", n, W + "/files/1", "bucket.s3.us-east-1.amazonaws.com")
    reaches("cloud connector to S3: origin rule on another path", n, W + "/a", "beta.ex.net", cookies={"beta": "1"})

    def names():
        o = OUT["key_headers"]
        policy = o.policy("aws_cloudfront_cache_policy", o.behavior("www.ex.com", "/api/1")["cache"])
        return sorted(header_config(policy)[1])
    equals("cache key: each header once, whatever its case", names, ["accept-language", "authorization"])


def checks_cache_rules():
    n = "rewrite_bypass"
    cached("16 bypass rule sees the rewritten path", n, *same("/img/1"), False)
    cached("16 cache rule for the original path doesn't match after a rewrite", n, *same("/app/1"), False)
    n = "cache_true"
    user = lambda x: {"headers": {"authorization": x}}
    cached("control: cache: true, no Authorization", n, *same("/api/a"), 7200)
    for path in ("/api/a", "/b.json", "/a.css"):
        cached(f"1 {path} isn't shared between users with Authorization", n, (path, user("A")), (path, user("B")), False)
    cached("1 bypass_by_default without Cache-Control", n, *same("/strict/a"), False)
    cached("control: bypass_by_default with Cache-Control", n, *same("/strict/a"), 600, max_age=600)
    n = "cache_key"
    for path, a, b in (("/cookie/a", {"cookies": {"lang": "de"}}, {"cookies": {"lang": "fr"}}),
                       ("/has_cookie/a", {"cookies": {"vip": "1"}}, {}),
                       ("/header/a", {"headers": {"x-plan": "gold"}}, {"headers": {"x-plan": "free"}}),
                       ("/geo/a", {"country": "DE"}, {"country": "US"}),
                       ("/lang/a", {"headers": {"accept-language": "de"}}, {"headers": {"accept-language": "fr"}}),
                       ("/device/a", {"device": "mobile"}, {"device": "desktop"})):
        cached(f"control: cache key {path}: same visitor", n, (path, a), (path, a), 7200)
        cached(f"1 cache key {path}: different visitors", n, (path, a), (path, b), False)


def checks_wildcard_settings():
    equals("6 wildcard DNS: custom error rule", lambda: re.findall(
        r"error_code\s*=\s*(\d+)", read(OUT["wildcard_error"].domain("a.ex.com"), "main.tf")), ["503"])
    n = "wildcard_and_www"
    equals("11 ssl rule for a host with its own record", lambda: OUT[n].origin_protocol("www.ex.com"), "http-only")
    equals("control: the wildcard distribution keeps https", lambda: OUT[n].origin_protocol("a.ex.com"), "https-only")
    cached_on_www = lambda: send(OUT[n], W + "/static/a")["ttl"]["default"]
    equals("control: cache rule for a host with its own record", cached_on_www, 3600)
    not_reported("6 ssl rule isn't reported for the wildcard", n, "ssl-www")
    not_reported("6 cache rule isn't reported for the wildcard", n, "static-www")
    goes_to("6 wildcard and www: rule for a wildcard host", n, "https://shop.ex.com/", T + "/shop")
    reported("6 rule for a host that isn't proxied is reported", n, "mail-rule")


def checks_response():
    n = "response_uri"
    def header(label, url, name, want):
        equals(label, lambda: send(OUT[n], W + url)["response_headers"].get(name), want)
    header("7 response rule: uri sees the query", "/a?q=1", "x-q", "1")
    header("7 response rule: full_uri sees the query", "/a?q=1", "x-full", "1")
    header("control: response rule: no match", "/a", "x-q", None)
    header("control: response rule: path", "/a?q=1", "x-path", "1")


def checks_cookie_headers():
    n, sid = "cookie_headers", {"cookies": {"sid": "1"}}
    to_origin = lambda url: lambda: send(OUT[n], W + url, **sid)["cookies"]
    equals("remove Cookie: the origin gets none", to_origin("/static/a"), {})
    equals("control: cookies on another path", to_origin("/a"), {"sid": "1"})
    has_header("a later header rule sees the original cookies", n, W + "/static/a", "x-sid", "1", **sid)
    cached("a cache rule doesn't see a removed cookie", n, ("/static/a", sid), ("/static/a", sid), 7200)
    cached("control: a cache rule sees the cookie on another path", n, ("/a", sid), ("/a", sid), False)
    goes_to("http.cookie as a value", "cookie_value", W + "/value", T + "/?c=sid=1", **sid)


def checks_response_removal():
    n, sent = "remove_response", dict(headers={"x-powered-by": "PHP", "server": "nginx"}, cookies={"sid": "1"})
    get = lambda url, i, **kw: lambda: respond(OUT[n], W + url, **{**sent, **kw})[i]
    for status in (200, 404):
        equals(f"remove a response header, status {status}", get("/a", 0, status=status), {"server": "nginx"})
        equals(f"remove a response header, other path, status {status}", get("/static/a", 0, status=status), {"server": "nginx"})
        equals(f"remove Set-Cookie on a path, status {status}", get("/static/a", 1, status=status), {})
    equals("control: Set-Cookie on another path", get("/a", 1), {"sid": "1"})
    equals("remove Set-Cookie on a condition", get("/a", 1, referer="https://partner.ex.net/"), {})
    header = {"x-a": "old", "x-b": "old"}
    equals("remove a header, then set it", lambda: get("/set", 0, headers=header)().get("x-a"), "new")
    equals("set a header, then remove it", lambda: get("/set", 0, headers=header)().get("x-b"), None)
    equals("control: remove without the set", get("/a", 0, headers=header), {})
    equals("set Set-Cookie replaces all cookies",
           lambda: respond(OUT["set_cookie"], W + "/set", cookies={"sid": "1", "a": "0"})[1], {"a": "b"})
    equals("control: set Set-Cookie, other path",
           lambda: respond(OUT["set_cookie"], W + "/a", cookies={"sid": "1"})[1], {"sid": "1"})


def checks_static_headers():
    n = "static_headers"
    for status in (200, 404):
        get = lambda path, s=status, **kw: lambda: respond(OUT[n], W + path, status=s, **kw)[0]
        equals(f"set a fixed response header, status {status}", get("/a"), {"x-env": "prod"})
        equals(f"a later rule for a path wins, status {status}", get("/docs"), {"x-env": "docs"})
        equals(f"managed transform removes X-Powered-By, status {status}",
               get("/docs", headers={"x-powered-by": "PHP"}), {"x-env": "docs"})
    equals("control: set a header on a condition",
           lambda: respond(OUT[n], W + "/docs", referer="https://partner.ex.net/")[0], {"x-env": "docs", "x-partner": "1"})


def checks_rewritten():
    n, sent = "rewritten_headers", {"x-a": "1", "x-c": "1"}
    get = lambda path, **kw: lambda: respond(OUT[n], W + path, headers=sent, **kw)[0]
    equals("header rules see the rewritten path", get("/blog/1"), {"x-b": "1", "x-c": "1"})
    equals("control: header rule on its own path", get("/api/1"), {"x-b": "1", "x-c": "1"})
    equals("header rule for a rewritten home page", get("/"), {**sent, "x-robots-tag": "noindex", "x-frame-options": "DENY"})
    equals("control: other path", get("/a"), sent)
    equals("control: a path without rewrites keeps the policy", get("/docs/1", status=404), {**sent, "x-docs": "1"})


def checks_raw_query():
    goes_to("the query keeps its order", "raw_query", W + "/keep?b=1&2=x&flag&e=", T + "/n?b=1&2=x&flag&e=")
    goes_to("a condition sees the original query", "raw_query", W + "/a?z=1&2=x&flag", T + "/exact")


def checks_fragment():
    goes_to("9 fragment stays at the end", "fragment", W + "/f?q=1", T + "/d?q=1#sec")
    goes_to("9 fragment stays at the end, bulk", "fragment", W + "/g?q=1", T + "/d?q=1#sec")
    goes_to("control: fragment without a query", "fragment", W + "/f", T + "/d#sec")


CHECKS = {
    checks_origins: ["or_two_headers", "origins", "s3_origins", "connector", "key_headers"], checks_or: ["or_other_host", "nested_or"], checks_cache_rules: ["rewrite_bypass", "cache_true", "cache_key"],
    checks_wildcard_settings: ["wildcard_error", "wildcard_and_www"], checks_response: ["response_uri"],
    checks_fragment: ["fragment"], checks_cookie_headers: ["cookie_headers", "cookie_value"],
    checks_static_headers: ["static_headers"],
    checks_rewritten: ["rewritten_headers"], checks_raw_query: ["raw_query"],
    checks_response_removal: ["remove_response", "set_cookie"],
    checks_plain: ["plain"], checks_blog_rewrite: ["blog_rewrite"], checks_bypass: ["bypass"],
    checks_bulk_hosts: ["bulk_two", "bulk_three"], checks_strings: ["regex_slash", "strings"],
    checks_https: ["to_https", "to_https_ssl", "http_promo", "ssl_rule"], checks_hosts: ["hosts", "wildcard_dns"],
    checks_uri: ["uri"], checks_bulk: ["bulk", "bulk_old_backup", "keep_query"],
    checks_geo: ["eu", "continent", "s3_country"],
    checks_origin: ["ssl_flexible", "ssl_strict", "s3_website", "plain"], checks_extension: ["extension"],
    checks_not_exact: ["security_headers", "or_branch"],
    checks_values: ["original_values", "between_phases", "no_header", "rewrite_cache"],
}
OUT = {}


def main():
    if not shutil.which("node"):
        print("SKIP: node is not installed")
        return 1 if os.environ.get("CDN_REQUIRE_NODE") else 0
    # The JS step runs terraform if it finds it. It would download the provider, so hide it.
    os.makedirs(os.path.join(WORK, "bin"))
    stub = os.path.join(WORK, "bin", "terraform")
    with open(stub, "w") as f:
        f.write("#!/bin/sh\nexit 1\n")
    os.chmod(stub, 0o755)
    selected = {f: names for f, names in CHECKS.items() if not sys.argv[1:] or set(names) & set(sys.argv[1:])}
    needed = sorted({n for names in selected.values() for n in names})
    with ThreadPoolExecutor(6) as pool:
        OUT.update(zip(needed, pool.map(lambda n: convert(n, **CONFIGS[n]), needed)))
    for fn, names in selected.items():
        print(f"\n{', '.join(names)}")
        fn()
    print(f"\n{len(FAILURES)} failed" if FAILURES else "\nAll passed")
    if os.environ.get("CDN_KEEP_OUTPUT"):
        print(f"Output: {WORK}")
    else:
        shutil.rmtree(WORK)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())

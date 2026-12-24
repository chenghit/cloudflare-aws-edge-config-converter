#!/usr/bin/env python3
"""Tests for migration-report.html (generate-report.py).

Runs the real pipelines on small backups, then checks the page text.

Run: python3 test/test_report.py   (exit 0 = all pass)
"""
import html
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "converter", "scripts")
fails = 0


def check(name, ok, detail=""):
    global fails
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if not ok:
        fails += 1
        print(f"         {str(detail)[-600:]}")


def write(path, result):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump({"success": True, "result": result}, f)


def run(script, *args):
    cmd = ["bash" if script.endswith(".sh") else sys.executable, os.path.join(SCRIPTS, script), *args]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def rule(name, expr, action="block", **kw):
    return {"id": name, "description": name, "action": action, "enabled": True, "expression": expr, **kw}


def backup(td, custom=(), dns=(), cache=(), **files):
    z = os.path.join(td, "cfg", "zone.example", "2026-01-02 03-04-05")
    write(f"{z}/WAF-Custom-Rules.txt", {"rules": list(custom)})
    write(f"{z}/DNS.txt", list(dns))
    write(f"{z}/Cache-Rules.txt", {"rules": list(cache)})
    for name, result in files.items():
        write(f"{z}/{name.replace('_', '-')}.txt", result)
    os.makedirs(os.path.join(td, "cfg", "account"), exist_ok=True)
    return os.path.join(td, "cfg")


def waf(cfg, out, *flags):
    return run("waf-pipeline.sh", cfg, os.path.join(out, "cloudflare-to-aws-waf"), *flags)


CDN_STAGES = ("cdn-parse-dns.py", "cdn-preprocess.py", "cdn-validate-chunk.py", "cdn-finalize.py",
              "cdn-validate-final.py", "cdn-generate-shared-policies.py", "cdn-generate-tf-scaffold.py",
              "cdn-generate-tests.py", "cdn-generate-js.py", "cdn-validate-js.py")


def cdn(cfg, out, stages=CDN_STAGES):
    run("cdn-init.sh", out)
    root = os.path.join(out, "cloudflare-to-aws-cdn")
    for s in stages:
        args = (cfg, root) if s in ("cdn-parse-dns.py", "cdn-preprocess.py") else (root,)
        rc, log = run(s, *args)
        if rc:
            print(f"         {s} exit {rc}: {log[-300:]}")
    return root


def report(out):
    """(raw HTML, visible text)"""
    rc, log = run("generate-report.py", out)
    path = os.path.join(out, "migration-report.html")
    if rc or not os.path.exists(path):
        return "", log
    raw = open(path, encoding="utf-8").read()
    body = re.sub(r"</?(td|th|tr|li|p|h\d|br|b|summary)[^>]*>", "\n", raw[raw.index("<main>"):])
    return raw, html.unescape(re.sub(r"<[^>]+>", "", body))


def edit(path, change):
    data = json.load(open(path))
    change(data)
    json.dump(data, open(path, "w"))


DNS = [{"name": "www.zone.example", "type": "CNAME", "content": "origin.host.example", "proxied": True},
       {"name": "ip.zone.example", "type": "A", "content": "192.0.2.7", "proxied": True},
       {"name": "loop.zone.example", "type": "CNAME", "content": "d1.cloudfront.net", "proxied": True}]
EVIL = '<script>alert("x")</script> **not bold** `not code`'
CUSTOM = [rule("plain", 'http.host eq "a"'),
          rule("pruned", 'http.host eq "a" and cf.bot_management.score lt 30'),
          rule("left-out", 'http.request.full_uri contains "/secret-expr"')]

print("== WAF only ==")
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "out dir")
    rc, log = waf(backup(td, CUSTOM), out)
    raw, text = report(out)
    check("pipeline and report run", rc == 0 and raw, log + text)
    check("zone and backup time are shown", "zone.example" in text and "2026-01-02 03-04-05" in text, text[:300])
    check("partly converted rule is listed with the removed field",
          "pruned" in text and "cf.bot_management.score" in text)
    check("whole rule left out, with its expression", "left-out" in text and "/secret-expr" in text)
    check("no CDN section", "Generated CloudFront resources" not in text)
    check("WebACL is attached without associate-web-acl", "update-distribution" in text)
    check("verify command has a full, quoted path", f"'{os.path.join(out, 'cloudflare-to-aws-waf')}'" in text)
    check("no network requests", not re.search(r'(src|href)="(?!#)|url\(|@import', raw))
    check("only templates outside ir/", sorted(os.listdir(os.path.join(out, "cloudflare-to-aws-waf"))) ==
          ["ir", "waf-cloudformation.json", "waf-cloudformation.readable.json"])
    before = re.sub(r"Report written [^<]+", "", raw)
    check("a rerun gives the same page", re.sub(r"Report written [^<]+", "", report(out)[0]) == before)

    meta = os.path.join(out, "cloudflare-to-aws-waf", "ir", "waf_metadata.json")
    edit(meta, lambda m: m.update(blocked_count=1, blocked_items=["WebACL big: WCU 6000"]))
    _, text = report(out)
    check("BLOCKED: page says do not deploy and names the item", "Do not deploy" in text and "WCU 6000" in text)

    # A failed run after a good one must not show the old result.
    with open(os.path.join(td, "cfg", "zone.example", "2026-01-02 03-04-05", "WAF-Custom-Rules.txt"), "w") as f:
        f.write("{broken")
    rc, _ = waf(os.path.join(td, "cfg"), out)
    _, text = report(out)
    check("failed rerun: page says failed, with the cause", rc != 0 and "The WAF conversion failed" in text
          and "WAF-Custom-Rules" in text and "WAF rules" not in text, text)

print("== special characters in a listed rule ==")
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "out")
    waf(backup(td, [rule(EVIL, 'http.host eq "a" and cf.bot_management.score lt 30')]), out)
    raw, text = report(out)
    check("shown exactly, escaped", EVIL in text and "<script>" not in raw)

print("== CDN only ==")
CACHE = [rule("images", 'http.request.uri.path wildcard "/images/*"', "set_cache_settings",
              action_parameters={"cache": True, "edge_ttl": {"mode": "override_origin", "default": 60}}),
         rule("js", 'http.request.uri.path wildcard "*.js"', "set_cache_settings",
              action_parameters={"cache": True, "edge_ttl": {"mode": "override_origin", "default": 90}})]
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "out")
    cfg = backup(td, CUSTOM, DNS, CACHE)
    root = cdn(cfg, out)
    raw, text = report(out)
    check("report is written", raw, text)
    check("no WAF section", "WAF rules" not in text and "Generated CloudFront resources" in text)
    check("IP origin is listed as excluded", "ip.zone.example" in text and "192.0.2.7" in text)
    check("CloudFront loop is listed as excluded", "loop.zone.example" in text)
    check("overlapping paths share one row", text.count("overlaps another cache behavior only in part") == 1
          and "*.js" in text and "/images/*" in text, text)
    check("only ir/ and terraform/", sorted(os.listdir(root)) == ["ir", "terraform"], os.listdir(root))

    summary = os.path.join(root, "ir", "cdn_summary.json")

    def size(s):
        s["js_failed"] = [{"hostname": "www.zone.example", "status": "SIZE_EXCEEDED", "detail": "11000B > 10240B"}]
        s["warnings"].append("QUOTA-REDESIGN — KVS too big")
    edit(summary, size)
    _, text = report(out)
    check("SIZE_EXCEEDED domain is listed", "SIZE_EXCEEDED: 11000B" in text)
    check("no deploy command includes the failed domain", "domains=()" in text and "domains/*/" not in text)
    check("QUOTA-REDESIGN: do not deploy", "Do not deploy" in text and "KVS too big" in text)

    cdn(cfg, out, CDN_STAGES[:5])
    _, text = report(out)
    check("stopped before the JavaScript stage: failed", "The CDN conversion failed" in text
          and "JavaScript generation" in text and "Generated CloudFront resources" not in text, text)

print("== both ==")
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "out")
    cfg = backup(td, CUSTOM, DNS, CACHE)
    waf(cfg, out, "--force-split")
    root = cdn(cfg, out)
    raw, text = report(out)
    check("both parts are there", "WAF rules" in text and "Generated CloudFront resources" in text, text[:500])
    check("WAF is deployed before CDN", text.index("Deploy the WAF stack") < text.index("Put the WebACL into")
          < text.index("Deploy the domains"))
    # The generated shell commands must really write the ARN.
    script = "\n".join(html.unescape(c) for c in re.findall(r"<pre><code>(.*?)</code></pre>", raw, re.S) if "set_acl" in c)
    fake = "aws() { echo arn:aws:wafv2:us-east-1:111122223333:global/webacl/x/1; }\n"
    tf = os.path.join(root, "terraform", "domains", "www_zone_example", "main.tf")
    for _ in range(2):
        r = subprocess.run(["bash", "-c", fake + script], cwd=out, capture_output=True, text=True)
    lines = open(tf).read().splitlines()
    at = [i for i, l in enumerate(lines) if "web_acl_id" in l]
    check("set_acl adds web_acl_id once, inside the module block", len(at) == 1 and lines[at[0] - 1].startswith('module "cdn_')
          and lines[at[0]].endswith('webacl/x/1"'), r.stderr + str(at))

print("== rules with the same name, rules without effect ==")
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "out")
    waf(backup(td, [rule("bots", 'http.host eq "a" and cf.waf.score lt 10'),
                    rule("bots", "cf.waf.score lt 9"),
                    rule("bots", 'http.request.full_uri contains "/x"')]), out)
    _, text = report(out)
    left = text[text.index("Rules that were not converted"):text.index("Partly converted rules")]
    check("each rule with a shared name is listed in its own place",
          "cf.waf.score lt 9" in left and "full_uri" in left and "lt 10" not in left, left)
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "out")
    waf(backup(td, [rule("lost", "ip.src in $gone"), rule("lost", "not ip.src in $gone"),
                    rule("lost", 'http.host eq "a" and not http.host in $gone')]), out)
    _, text = report(out)
    check("a rule with a missing list rules out 'Ready to deploy'",
          "Ready to deploy" not in text and all(f"Custom rule {w}" in text for w in (
              "1 'lost' matches no request", "2 'lost' matches EVERY request", "3 'lost' ignores one")), text[:3000])
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "out")
    waf(backup(td, [rule("elsewhere", 'http.host eq "gone.example"')], DNS), out, "--force-split")
    _, text = report(out)
    check("a rule no WebACL contains rules out 'Ready to deploy'",
          "Ready to deploy" not in text and "'elsewhere' matches no proxied domain" in text, text[:600])
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "out")
    waf(backup(td, [rule("fine", 'http.host eq "a"')]), out)
    check("a clean conversion is ready to deploy", "Ready to deploy" in report(out)[1])

print("== risks ==")


def risks(raw):
    """Titles of the risks, in the order of the page."""
    return re.findall(r'<h4 id="risk-([^"]+)"', raw)


def block(raw, key):
    part = raw[raw.index(f'<h4 id="risk-{key}"'):]
    return html.unescape(re.sub(r"<[^>]+>", " ", part[:re.search(r"</div>\n(<div class=.note|<h2|<h3)", part).start()]))


def settings(td, dns, cache=(), **files):
    out = os.path.join(td, "out")
    cdn(backup(td, dns=dns, cache=cache, **files), out)
    return report(out)[0]


HOST = [DNS[0]]
S3 = [{"name": "s3.zone.example", "type": "CNAME", "content": "b.s3.us-east-1.amazonaws.com", "proxied": True}]
API = [rule("api-rule", 'starts_with(http.request.uri.path, "/api/")', "set_cache_settings", action_parameters={"cache": True}),
       rule("ttl-rule", 'starts_with(http.request.uri.path, "/pages/")', "set_cache_settings",
            action_parameters={"cache": True, "edge_ttl": {"mode": "override_origin", "default": 60}})]
with tempfile.TemporaryDirectory() as td:
    raw = settings(td, HOST, API)
    first = block(raw, "set-cookie")
    check("Set-Cookie is the first risk", risks(raw)[0] == "set-cookie", risks(raw))
    check("it lists each caching rule with its path and TTL",
          re.search(r"api-rule\s+/api/\*\s+no", first) and re.search(r"ttl-rule\s+/pages/\*\s+yes", first), first)
    check("it lists static files that are cached by default", "Static files such as" in first)
    check("only what this configuration triggers", set(risks(raw)) == {"set-cookie", "origin-certificate", "ssl-mode"}, risks(raw))


def cached(raw):
    """{rule: (paths, fixed edge TTL)} of the table with cached responses."""
    if "set-cookie" not in risks(raw):
        return {}
    part = raw[raw.index('<h4 id="risk-set-cookie"'):]
    rows = [[re.sub(r"<[^>]+>", " ", c).split() for c in re.findall(r"<td[^>]*>(.*?)</td>", r, re.S)]
            for r in re.findall(r"<tr>(.*?)</tr>", part[:part.index("</table>")], re.S)]
    return {" ".join(r[0])[:12]: (" ".join(r[1]), " ".join(r[2])) for r in rows if r}


def cache_rule(name, expression, **parameters):
    return rule(name, expression, "set_cache_settings", action_parameters=parameters)


def ttl(seconds):
    return {"mode": "override_origin", "default": seconds}


AT_API = 'starts_with(http.request.uri.path, "/api/")'
STATIC = "Static files"
TO_API = {"rules": [rule("to-api", AT_API, "route", action_parameters={"origin": {"host": "api.host.example", "port": 8443},
                                                                      "host_header": "api.host.example"})]}
RESPECT = {"mode": "respect_origin"}
for name, dns, rules, files, expected in (
        ("one rule for everything", HOST, [cache_rule("all", "true", cache=True, edge_ttl=ttl(3600))], {}, {"all": ("*", "yes")}),
        ("S3 site with one custom origin", S3, [cache_rule("api", AT_API, cache=True, edge_ttl=ttl(3600))], {"Origin_Rules": TO_API},
         {"api": ("/api/*", "yes")}),
        ("a later rule turns the path off", HOST, [cache_rule("api", AT_API, cache=True, edge_ttl=ttl(3600)),
                                                   cache_rule("off", AT_API, cache=False)], {}, {STATIC: ("All other paths", "no")}),
        ("a later rule turns everything off", HOST, [cache_rule("api", AT_API, cache=True, edge_ttl=ttl(3600)),
                                                     cache_rule("off", "true", cache=False)], {}, {}),
        ("an edge TTL of 0", HOST, [cache_rule("api", AT_API, cache=True, edge_ttl=ttl(0))], {}, {STATIC: ("All other paths", "no")}),
        ("a later rule respects the origin", HOST, [cache_rule("api", AT_API, cache=True, edge_ttl=ttl(3600)),
                                                    cache_rule("later", AT_API, edge_ttl=RESPECT)], {},
         {"api": ("/api/*", "no"), STATIC: ("All other paths", "no")})):
    with tempfile.TemporaryDirectory() as td:
        got = {k.replace("Static files".ljust(12), STATIC): v for k, v in cached(settings(td, dns, rules, **files)).items()}
        check(f"cached responses: {name}", got == expected, got)

# The command must show the cookie of an origin with a self-signed certificate, and must not look like
# "no cookie" when there is no connection.
import http.server  # noqa: E402
import ssl  # noqa: E402
import threading  # noqa: E402


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Set-Cookie", f"host={self.headers['Host']}")
        self.end_headers()

    def log_message(self, *args):
        pass


with tempfile.TemporaryDirectory() as td:
    raw = settings(td, S3, [cache_rule("api", AT_API, cache=True)], Origin_Rules=TO_API)
    part = raw[raw.index('<h4 id="risk-set-cookie"'):]
    command = html.unescape(re.search(r"<pre><code>(.*?)</code></pre>", part, re.S).group(1))
    check("the origins to test, with their port and Host header",
          re.search(r"api\.host\.example:8443\s+https://api\.host\.example", block(raw, "set-cookie")), block(raw, "set-cookie"))
    key, cert = os.path.join(td, "k.pem"), os.path.join(td, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "1",
                    "-subj", "/CN=other.example"], check=True, capture_output=True)
    for scheme in ("https", "http"):
        server = http.server.HTTPServer(("127.0.0.1", 0), Origin)
        if scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        filled = (command.replace("<origin>", f"127.0.0.1:{server.server_port}").replace("<site>", f"{scheme}://www.zone.example")
                  .replace("<path>", "a"))
        fetch = lambda: subprocess.run(["bash", "-c", filled], capture_output=True, text=True).stdout
        out = fetch()
        check(f"the check command shows the cookie ({scheme}, self-signed)", "HTTP/" in out and "host=www.zone.example" in out, filled + out)
        server.shutdown()
        server.server_close()
        check(f"no connection: no HTTP line ({scheme})", fetch() == "")

with tempfile.TemporaryDirectory() as td:
    raw = settings(td, S3, API)
    check("a site with only S3 origins: no cookie and no certificate risk",
          raw and not {"set-cookie", "origin-certificate"} & set(risks(raw)), risks(raw))
    check("no risks: nothing asks for a review", "Risks to handle" not in raw and "Ready to deploy" in raw, risks(raw))
HEADERS = {"rules": [rule("cors-rule", "true", "rewrite", action_parameters={"headers": {
    "Access-Control-Allow-Origin": {"operation": "add", "value": "*"}}})]}
ORIGIN = {"rules": [rule("origin-rule", "http.request.method eq \"GET\" and http.request.uri.path matches \"^/x\" and ip.src.asnum eq 1", "route",
                         action_parameters={"origin": {"host": "other.host.example"}})]}
PRIVATE = [rule("private-rule", "ip.src eq 192.0.2.1", "set_cache_settings", action_parameters={"cache": False})]
with tempfile.TemporaryDirectory() as td:
    raw = settings(td, DNS, PRIVATE, Response_Header_Transform=HEADERS, Origin_Rules=ORIGIN, SSL={"value": "full"},
                   TLS_Client_Auth={"value": "on"}, Browser_Check={"value": "on"}, WebP={"value": "on"})
    found = risks(raw)
    check("each problem has its own risk, worst first", found == [
        "set-cookie", "uncached", "origin-certificate", "client-certificate", "wrong-origin", "cors", "excluded",
        "features-protection", "features"], found)
    check("the affected rules are named", all(name in block(raw, key) for key, name in (
        ("uncached", "private-rule"), ("wrong-origin", "origin-rule"), ("cors", "cors-rule"))))
    links = set(re.findall(r'href="#([^"]+)"', raw)) - set(re.findall(r' id="([^"]+)"', raw))
    check("every link has a target", not links, links)

    def add(s):
        s["warnings"].append("A brand new message `x`")
    edit(os.path.join(td, "out", "cloudflare-to-aws-cdn", "ir", "cdn_summary.json"), add)
    raw = report(os.path.join(td, "out"))[0]
    check("an unknown message is shown as a risk", "A brand new message" in block(raw, "other"))

# Every message in the scripts has a place, so a new one needs a decision.
sys.path.insert(0, SCRIPTS)
import ast  # noqa: E402
import report_risks  # noqa: E402

MESSAGE_LISTS = re.compile(r"warnings$|^warns$")
placed = total = 0
lost = []


def as_text(node):
    if isinstance(node, ast.Constant):
        return str(node.value)
    if isinstance(node, ast.JoinedStr):
        return "".join(as_text(v) for v in node.values)
    if isinstance(node, ast.BinOp):
        return as_text(node.left) + as_text(node.right)
    if isinstance(node, ast.FormattedValue):
        return {"QUOTA_REDESIGN": report_risks.QUOTA_REDESIGN, "QUOTA_RAISE": report_risks.QUOTA_RAISE,
                "OUTCOME_LOSSY": "LOSSY_WITH_WARNING", "w": "(extra charges apply)"}.get(ast.unparse(node.value), "7")
    return "7"


for script in sorted(os.listdir(SCRIPTS)):
    if not script.endswith(".py") or script in ("cdn-parse-dns.py", "waf-validate-ir.py", "cdn-validate-chunk.py", "cdn-validate-final.py"):
        continue       # these only print to the terminal
    tree = ast.parse(open(os.path.join(SCRIPTS, script)).read())
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            names.setdefault(node.targets[0].id, []).append(node.value)
    for node in ast.walk(tree):
        texts = []
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "append" \
                and MESSAGE_LISTS.search(ast.unparse(node.func.value).rstrip("'])").split("'")[-1].split(".")[-1]):
            texts = names.get(node.args[0].id, []) if isinstance(node.args[0], ast.Name) else [node.args[0]]
        elif isinstance(node, ast.Assign) and ast.unparse(node.targets[0]).endswith("['warning']"):
            texts = [node.value]
        for text in filter(lambda t: re.search("[a-z]{3}", t), map(as_text, texts)):
            total += 1
            if report_risks.route(text) == "other":
                lost.append((script, text[:90]))
check(f"every message in the scripts has a place ({total} found)", total > 20 and not lost, lost)

print("== nothing to report ==")
with tempfile.TemporaryDirectory() as td:
    rc, log = run("generate-report.py", td)
    check("empty folder: FATAL", rc == 1 and "STATUS: FATAL" in log, log)

print(f"\n{'All checks passed.' if not fails else f'{fails} check(s) FAILED'}")
sys.exit(1 if fails else 0)

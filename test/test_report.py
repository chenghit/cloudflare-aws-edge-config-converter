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


def backup(td, custom=(), dns=(), cache=()):
    z = os.path.join(td, "cfg", "zone.example", "2026-01-02 03-04-05")
    write(f"{z}/WAF-Custom-Rules.txt", {"rules": list(custom)})
    write(f"{z}/DNS.txt", list(dns))
    write(f"{z}/Cache-Rules.txt", {"rules": list(cache)})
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
    check("no CDN section", "CDN results" not in text)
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
          and "WAF-Custom-Rules" in text and "WAF results" not in text, text)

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
    check("no WAF section", "WAF results" not in text and "CDN results" in text)
    check("IP origin is listed as excluded", "ip.zone.example" in text and "192.0.2.7" in text)
    check("CloudFront loop is listed as excluded", "loop.zone.example" in text)
    check("overlapping paths share one row", text.count("only partly overlaps another cache behavior") == 2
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
          and "JavaScript generation" in text and "CDN results" not in text, text)

print("== both ==")
with tempfile.TemporaryDirectory() as td:
    out = os.path.join(td, "out")
    cfg = backup(td, CUSTOM, DNS, CACHE)
    waf(cfg, out, "--force-split")
    root = cdn(cfg, out)
    raw, text = report(out)
    check("both parts are there", "WAF results" in text and "CDN results" in text, text[:500])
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

print("== nothing to report ==")
with tempfile.TemporaryDirectory() as td:
    rc, log = run("generate-report.py", td)
    check("empty folder: FATAL", rc == 1 and "STATUS: FATAL" in log, log)

print(f"\n{'All checks passed.' if not fails else f'{fails} check(s) FAILED'}")
sys.exit(1 if fails else 0)

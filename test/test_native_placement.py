#!/usr/bin/env python3
"""Placement-level regression for the native-mechanism condition invariant.

Root cause this locks down (found over review rounds 5–?): CloudFront's NATIVE
mechanisms — cache behavior settings, distribution settings, response-headers
policy, compression, cloud-connector origin — can only be scoped by a single path
pattern, NOT by a per-request predicate (header/cookie/geo/multi-path-OR). Only a
CloudFront Function can gate on an arbitrary condition, but it can't touch these
native settings. So a rule mapped to a native mechanism whose condition doesn't
reduce (after host-routing) to ONE path pattern CANNOT be carried faithfully and
must be reported non-convertible — never silently applied to `*` (widening) or
dropped. That invariant used to be enforced only for cache rules; native_placement
now enforces it for every native mechanism in _place_result.

Unlike processor-return unit tests, this asserts the FINAL PLACEMENT in the
preprocessed IR (where cache_policy / response_headers_policy / origin live and
where non_convertible is recorded) — the real end state a reviewer asked for.

Run: python3 test_native_placement.py  (exit 0 = all pass). Runs the real
parse-dns + preprocess; needs no terraform / AWS / boto3.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(_REPO, "converter", "scripts")

FAILURES = []


def check(label, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    if not cond:
        FAILURES.append((label, detail))
        if detail:
            print(f"           {detail}")


def _wrap(rules):
    return {"success": True, "result": {"rules": rules}}


def _rule(rid, expr, action, params, desc=""):
    return {"id": rid, "version": "1", "enabled": True, "action": action,
            "action_parameters": params, "description": desc, "expression": expr}


DNS = {"result": [{"id": "1" * 32, "name": "www.example.com", "type": "CNAME",
                   "content": "origin.example.net", "proxied": True, "ttl": 1}]}


def _run(stage, *args):
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, stage), *args],
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def _preprocess(files):
    """Build a backup with the given per-phase files, run parse-dns + preprocess,
    return the single domain's accumulator IR."""
    tmp = tempfile.mkdtemp(prefix="native_place_")
    try:
        zone = os.path.join(tmp, "backup", "example.com", "2026-08-09 00-00-00")
        os.makedirs(os.path.join(tmp, "backup", "account", "2026-08-09 00-00-00"))
        os.makedirs(zone)
        with open(os.path.join(zone, "DNS.txt"), "w") as f:
            json.dump(DNS, f)
        for name, data in files.items():
            with open(os.path.join(zone, name), "w") as f:
                json.dump(data, f)
        cdn = os.path.join(tmp, "out")
        rc, log = _run("cdn-init.sh", cdn) if False else (0, "")
        subprocess.run(["bash", os.path.join(SCRIPTS, "cdn-init.sh"), cdn],
                       capture_output=True, text=True)
        cdn_dir = os.path.join(cdn, "cloudflare-to-aws-cdn")
        rc, log = _run("cdn-parse-dns.py", os.path.join(tmp, "backup"), cdn_dir)
        assert "STATUS: OK" in log, log[-400:]
        rc, log = _run("cdn-preprocess.py", os.path.join(tmp, "backup"), cdn_dir)
        assert rc == 0, log[-600:]
        acc = os.path.join(cdn_dir, "ir", "accumulator")
        files_out = [f for f in os.listdir(acc) if f.endswith(".json")]
        return json.load(open(os.path.join(acc, files_out[0])))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _behavior(ir, path):
    for b in ir["cache_behaviors"]:
        if b["path_pattern"] == path:
            return b
    return None


def _all_nc(ir):
    return [nc for b in ir["cache_behaviors"] for nc in b.get("non_convertible", [])]


# ── Compression (cache-policy attribute) ──────────────────────────────────────

print("== compression_setting placement ==")
# header condition (per-request) → non_convertible, NOT a global compression toggle
ir = _preprocess({"Compression-Rules.txt": _wrap([
    _rule("a" * 32, 'http.request.headers["x"] eq "1"', "set_config",
          {"algorithms": [{"name": "none"}]}, "no-compress when header x")])})
check("compression gated on header -> non_convertible", len(_all_nc(ir)) == 1,
      f"non_convertible={_all_nc(ir)}")
check("compression gated on header -> default behavior NOT toggled off",
      _behavior(ir, "*")["cache_policy"].get("enable_gzip", True) is True)

# path condition → lands on that path's behavior, default untouched
ir = _preprocess({"Compression-Rules.txt": _wrap([
    _rule("b" * 32, 'http.request.uri.path eq "/img"', "set_config",
          {"algorithms": [{"name": "gzip"}, {"name": "brotli"}]}, "compress /img")])})
check("compression gated on path -> /img behavior exists", _behavior(ir, "/img") is not None)
check("compression gated on path -> no non_convertible", len(_all_nc(ir)) == 0,
      f"non_convertible={_all_nc(ir)}")

# unconditional → default behavior, no non_convertible
ir = _preprocess({"Compression-Rules.txt": _wrap([
    _rule("c" * 32, "true", "set_config", {"algorithms": [{"name": "gzip"}]}, "compress all")])})
check("compression unconditional -> no non_convertible", len(_all_nc(ir)) == 0)


# ── Response-headers policy (per-behavior) ─────────────────────────────────────

print("== response_headers_policy placement ==")
# security header (HSTS) gated on a PATH → must land on that path's behavior
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("d" * 32, 'http.request.uri.path eq "/admin"', "rewrite",
          {"headers": {"Strict-Transport-Security": {"operation": "set", "value": "max-age=31536000"}}},
          "HSTS on /admin")])})
admin = _behavior(ir, "/admin")
check("HSTS on /admin -> /admin behavior exists", admin is not None)
check("HSTS on /admin -> header on /admin, not default",
      admin is not None and "Strict-Transport-Security" in admin["response_headers_policy"]["security_headers"]
      and "Strict-Transport-Security" not in _behavior(ir, "*")["response_headers_policy"]["security_headers"])

# STATIC security header (HSTS) gated on a header condition: PHASE-1 — the RHP
# can't gate a per-request predicate, AND a viewer-response CFF would silently NOT
# apply it to error responses (origin 4xx/5xx, custom-error, WAF block) that the
# Cloudflare rule covers. No faithful CloudFront equivalent → NON_CONVERTIBLE, not a
# CFF that hides the error-response gap (reverses round-9 #5, per the mechanism facts
# confirmed with dual AWS subagents).
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("e" * 32, 'http.request.headers["x"] eq "1"', "rewrite",
          {"headers": {"Strict-Transport-Security": {"operation": "set", "value": "max-age=31536000"}}},
          "HSTS on header-cond")])})
check("conditional static security header -> non_convertible (no error-response-gap masking)",
      len(_all_nc(ir)) == 1, f"nc={_all_nc(ir)}")
_hsts_cff = [o for b in ir["cache_behaviors"] for o in b["viewer_response_ops"]
             if o["params"].get("name") == "Strict-Transport-Security"]
check("conditional static security header -> NOT emitted as a (gap-masking) CFF op",
      len(_hsts_cff) == 0, f"ops={_hsts_cff}")
# a NON-security dynamic header gated on a header condition → CFF op, NOT
# non_convertible (CFF gates on any condition). Confirms we didn't over-report.
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("g" * 32, 'http.request.headers["x"] eq "1"', "rewrite",
          {"headers": {"X-Custom": {"operation": "set", "value": "v"}}}, "custom hdr on header-cond")])})
check("non-security header gated on header -> CFF op, NOT non_convertible (no over-report)",
      len(_all_nc(ir)) == 0, f"nc={_all_nc(ir)}")


# ── Cloud connector (behavior origin) ──────────────────────────────────────────

print("== cloud_connector placement ==")
# header condition → non_convertible (can't re-point origin per request)
ir = _preprocess({"Cloud-Connector-Rules.txt": _wrap([
    {"id": "f" * 32, "enabled": True, "expression": 'http.request.headers["x"] eq "1"',
     "provider": "aws_s3", "description": "connector on header",
     "parameters": {"host": "bucket.s3.amazonaws.com"}}])})
check("cloud_connector gated on header -> non_convertible", len(_all_nc(ir)) == 1, f"nc={_all_nc(ir)}")


# ── Configuration rule: ssl (per-behavior VPP) vs min_tls (distribution) ───────

print("== config_rule ssl / min_tls placement ==")
# ssl → the protocol to the origin. Viewers are always redirected to https.
ir = _preprocess({"Configuration-Rules.txt": _wrap([
    _rule("1" * 32, "true", "set_config", {"ssl": "flexible"}, "ssl flexible sitewide")])})
check("ssl flexible -> http to the origin, https for viewers, no non_convertible",
      _behavior(ir, "*")["origin"]["protocol"] == "http" and _behavior(ir, "*")["origin"]["port"] == 80
      and _behavior(ir, "*")["distribution_settings"].get("viewer_protocol_policy") == "redirect-to-https"
      and len(_all_nc(ir)) == 0, f"nc={_all_nc(ir)}, ds={_behavior(ir, '*')['distribution_settings']}")

# ssl gated on a path (per-request) → non_convertible (VPP is site-wide here)
ir = _preprocess({"Configuration-Rules.txt": _wrap([
    _rule("2" * 32, 'http.request.uri.path eq "/a"', "set_config", {"ssl": "full"}, "ssl on path")])})
check("ssl gated on path -> non_convertible (no widening)", len(_all_nc(ir)) == 1, f"nc={_all_nc(ir)}")

# min_tls unconditional → distribution minimum_protocol_version
ir = _preprocess({"Configuration-Rules.txt": _wrap([
    _rule("3" * 32, "true", "set_config", {"min_tls_version": "1.3"}, "min tls sitewide")])})
check("min_tls true -> minimum_protocol_version set, no non_convertible",
      _behavior(ir, "*")["distribution_settings"].get("minimum_protocol_version") == "TLSv1.2_2021"
      and len(_all_nc(ir)) == 0, f"ds={_behavior(ir, '*')['distribution_settings']}")

# min_tls gated on header → non_convertible
ir = _preprocess({"Configuration-Rules.txt": _wrap([
    _rule("4" * 32, 'http.request.headers["x"] eq "1"', "set_config", {"min_tls_version": "1.2"}, "min tls on header")])})
check("min_tls gated on header -> non_convertible", len(_all_nc(ir)) == 1, f"nc={_all_nc(ir)}")


# ── ACCEPTANCE: rule-order stacking, cross-overlap, F1 condition source ─────────
# These lock down the round-6 refactor's mandate (reviewer conditions F1/F2/F3):
# native effects replay in SOURCE-RULE order (last match wins), cross-overlap is
# reported not guessed, and an RHP result gates on its OWN screened condition.


def _ttl(beh):
    return beh["cache_policy"]["ttl"]["default"] if beh else None


print("== ACCEPTANCE: native effect replay in source-rule order (last match wins) ==")
# global TTL=60 (rule 1) THEN /admin TTL=3600 (rule 2): /admin's own more-specific
# rule is LAST → 3600 wins on /admin; default stays 60.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("a1" + "0" * 30, "true", "x",
          {"edge_ttl": {"mode": "override_origin", "default": 60}}, "global 60"),
    _rule("a2" + "0" * 30, 'http.request.uri.path eq "/admin"', "x",
          {"edge_ttl": {"mode": "override_origin", "default": 3600}}, "admin 3600"),
])})
check("order: global-then-path -> /admin=3600 (own rule last)", _ttl(_behavior(ir, "/admin")) == 3600,
      f"/admin ttl={_ttl(_behavior(ir, '/admin'))}")
check("order: global-then-path -> default=60", _ttl(_behavior(ir, "*")) == 60)

# REVERSED source order — /admin TTL=3600 (rule 1) THEN global TTL=60 (rule 2):
# the global rule is LAST and CONTAINS /admin, so 60 wins EVERYWHERE (this is the
# exact case the reverted overlay got wrong — it hardcoded path-wins).
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("b1" + "0" * 30, 'http.request.uri.path eq "/admin"', "x",
          {"edge_ttl": {"mode": "override_origin", "default": 3600}}, "admin 3600"),
    _rule("b2" + "0" * 30, "true", "x",
          {"edge_ttl": {"mode": "override_origin", "default": 60}}, "global 60"),
])})
check("order: path-then-global -> /admin=60 (later global overrides, was 3600 bug)",
      _ttl(_behavior(ir, "/admin")) == 60, f"/admin ttl={_ttl(_behavior(ir, '/admin'))}")
check("order: path-then-global -> default=60", _ttl(_behavior(ir, "*")) == 60)

print("== ACCEPTANCE: cross-overlap native effect -> non_convertible (not guessed) ==")
# A cache behavior at *.js (created by an extension cache rule) and a compression
# rule scoped to /api/* GENUINELY cross-overlap: a request /api/x.js matches both,
# yet neither pattern contains the other. CloudFront can't apply compression to
# only the /api/ slice of the *.js behavior → non_convertible on that behavior.
ir = _preprocess({
    "Cache-Rules.txt": _wrap([
        _rule("c1" + "0" * 30, 'http.request.uri.path.extension in {"js"}', "x",
              {"edge_ttl": {"mode": "override_origin", "default": 30}}, "js behavior")]),
    "Compression-Rules.txt": _wrap([
        _rule("c2" + "0" * 30, 'http.request.uri.path wildcard "/api/*"',
              "x", {"algorithms": [{"name": "gzip"}]}, "compress /api/*")]),
})
# *.js behavior exists; /api/* compression cross-overlaps it (a /api/x.js request
# matches both, neither contains the other) → non_convertible recorded, NOT guessed.
_ncs = _all_nc(ir)
check("cross-overlap (/api/* vs *.js): reported non_convertible (not silently applied)",
      any("overlap only in part" in n.get("reason", "") for n in _ncs), f"nc={_ncs}")
# a later rule for all requests sets the same: on Cloudflare the earlier rule has no effect either
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("ov1" + "0" * 29, 'ends_with(http.request.uri.path, ".js")', "x", {"edge_ttl": {"mode": "override_origin", "default": 60}}, "js"),
    _rule("ov2" + "0" * 29, 'starts_with(http.request.uri.path, "/api/")', "x", {"edge_ttl": {"mode": "override_origin", "default": 90}}, "api"),
    _rule("ov3" + "0" * 29, "true", "x", {"edge_ttl": {"mode": "override_origin", "default": 120}}, "all")])})
check("cross-overlap: rules that a later rule overrides everywhere aren't reported",
      not _all_nc(ir) and {b["cache_policy"]["ttl"]["min"] for b in ir["cache_behaviors"]} == {120}, f"nc={_all_nc(ir)}")

print("== ACCEPTANCE: conditional static header after OR-prune -> non_convertible ==")
# HSTS set on (mappable header OR unmappable bot-score). _screen_unmappable prunes
# the bot-score branch → the header-only pruned condition is still a per-request
# predicate. PHASE-1: it's a conditional static security header → non_convertible
# (RHP can't gate it; a CFF misses error responses), and it must be VISIBLE — never
# a silent drop and never the false-rendering raw OR emitted as a CFF op.
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("d1" + "0" * 30,
          'http.request.headers["x"] eq "1" or cf.bot_management.score gt 30', "rewrite",
          {"headers": {"Strict-Transport-Security": {"operation": "set", "value": "max-age=1"}}},
          "hsts header-or-botscore")])})
_d1 = [o for b in ir["cache_behaviors"] for o in b["viewer_response_ops"]
       if o["params"].get("name") == "Strict-Transport-Security"]
check("conditional static HSTS after OR-prune -> non_convertible, no CFF op",
      len(_d1) == 0 and any("Strict-Transport" in n["reason"] or "header" in n["reason"].lower()
                            for n in _all_nc(ir)), f"nc={_all_nc(ir)} ops={_d1}")
check("the removed `or` branch is reported too",
      any("without one part of its `or`" in n["reason"] for n in _all_nc(ir)), f"nc={_all_nc(ir)}")

print("== ACCEPTANCE: full_uri scheme -- https maps to path, http rejected ==")
# https:// full_uri cache rule → faithful path behavior (scheme redundant under
# redirect-to-https).
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("e1" + "0" * 30, 'http.request.full_uri wildcard "https://www.example.com/files/*"',
          "x", {"edge_ttl": {"mode": "override_origin", "default": 120}}, "https files")])})
check("scheme: https full_uri -> /files/* behavior, no non_convertible",
      _behavior(ir, "/files/*") is not None and len(_all_nc(ir)) == 0,
      f"behs={[b['path_pattern'] for b in ir['cache_behaviors']]} nc={_all_nc(ir)}")
# http:// full_uri cache rule → scheme can't be expressed as a path → non_convertible.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("e2" + "0" * 30, 'http.request.full_uri wildcard "http://www.example.com/files/*"',
          "x", {"edge_ttl": {"mode": "override_origin", "default": 120}}, "http files")])})
check("scheme: http-only full_uri -> non_convertible (no silent scheme drop)",
      len(_all_nc(ir)) == 1 and _behavior(ir, "/files/*") is None,
      f"behs={[b['path_pattern'] for b in ir['cache_behaviors']]} nc={_all_nc(ir)}")

print("== ACCEPTANCE: every enabled rule leaves a trace (no silent drop) ==")
# A diverse rule set: a convertible cache rule, a non-convertible (geo) cache rule,
# and a security header. Every rule ID must appear SOMEWHERE (native effect applied
# → shows as a behavior it created / TTL; op; or non_convertible). We assert the
# invariant's contrapositive: no rule yields the INTERNAL "produced no output" nc.
ir = _preprocess({
    "Cache-Rules.txt": _wrap([
        _rule("f1" + "0" * 30, 'http.request.uri.path eq "/cached"', "x",
              {"edge_ttl": {"mode": "override_origin", "default": 300}}, "cached"),
        _rule("f2" + "0" * 30, 'ip.src.country eq "CN"', "x",
              {"edge_ttl": {"mode": "override_origin", "default": 5}}, "geo cache (nc)")]),
    "Response-Header-Transform.txt": _wrap([
        _rule("f3" + "0" * 30, "true", "rewrite",
              {"headers": {"X-Frame-Options": {"operation": "set", "value": "DENY"}}}, "xfo")]),
})
_internal = [n for n in _all_nc(ir) if "produced no output" in n.get("reason", "")]
check("invariant: no rule silently dropped (no INTERNAL 'produced no output')",
      len(_internal) == 0, f"orphans={_internal}")
# the geo cache rule specifically must be a VISIBLE non_convertible.
check("invariant: geo cache rule surfaced as non_convertible",
      any(n["cf_source_rule"].startswith("f2") for n in _all_nc(ir)), f"nc={_all_nc(ir)}")


def _cache_ttl(ir, path):
    b = _behavior(ir, path)
    return b["cache_policy"]["ttl"]["default"] if b else None


def _resp_ops(ir, path):
    b = _behavior(ir, path)
    return b["viewer_response_ops"] if b else []


# ── round-7 review: ordering, reset, case, VPP-scheme ──────────────────────────
print("== ACCEPTANCE(r7): native reset effects last-wins (F2) ==")
# override 60 then respect_origin (a RESET) → factory 7200 wins (was stuck at 60).
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("g1" + "0" * 30, "true", "x", {"edge_ttl": {"mode": "override_origin", "default": 60}}, "ttl 60"),
    _rule("g2" + "0" * 30, "true", "x", {"edge_ttl": {"mode": "respect_origin"}}, "respect (reset)")])})
check("F2: override then respect_origin -> factory TTL 7200 (reset wins)",
      _cache_ttl(ir, "*") == 7200, f"ttl={_cache_ttl(ir, '*')}")
# cache=false then cache=true (a RESET) → caching re-enabled (was stuck disabled).
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("h1" + "0" * 30, "true", "x", {"cache": False}, "no-cache"),
    _rule("h2" + "0" * 30, "true", "x", {"cache": True}, "cache (reset)")])})
check("F2: cache=false then cache=true -> caching_disabled False (reset wins)",
      _behavior(ir, "*")["cache_policy"]["caching_disabled"] is False)

print("== one header changed by several response rules ==")


def _hsts(*rules):
    ir = _preprocess({"Response-Header-Transform.txt": _wrap([
        _rule(f"i{n}" + "0" * 30, expr, "rewrite", {"headers": {"Strict-Transport-Security": header}}, f"hsts {n}")
        for n, (expr, header) in enumerate(rules)])})
    policy = _behavior(ir, "*")["response_headers_policy"]
    return ("Strict-Transport-Security" in policy["security_headers"], policy["remove_headers"],
            [o["type"] for o in sorted(_resp_ops(ir, "*"), key=lambda o: o["seq"])])


_SET, _REMOVE = {"operation": "set", "value": "max-age=1"}, {"operation": "remove"}
_COND = 'http.referer contains "x"'
# The policy does both, the last rule wins.
check("remove, then set -> the policy sets it", _hsts(("true", _REMOVE), ("true", _SET)) == (True, [], []))
check("set, then remove -> the policy removes it",
      _hsts(("true", _SET), ("true", _REMOVE)) == (False, ["strict-transport-security"], []))
# CloudFront applies the policy before the function.
check("remove, then set on a condition -> policy, then function",
      _hsts(("true", _REMOVE), (_COND, {"operation": "set", "expression": "http.host"}))
      == (False, ["strict-transport-security"], ["set_response_header"]))
check("set in the function, then remove -> both in the function",
      _hsts((_COND, {"operation": "set", "expression": "http.host"}), ("true", _REMOVE))
      == (False, [], ["set_response_header", "remove_response_header"]))
_r = _hsts(("true", _SET), (_COND, _REMOVE))
check("set, then remove on a condition -> policy, then function",
      _r == (True, [], ["remove_response_header"]), _r)

print("== ACCEPTANCE(r7): case-insensitive wildcard converts natively + warns (F4) ==")
# eq (case-sensitive) → native, NO warning.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("j1" + "0" * 30, 'http.request.uri.path eq "/Api"', "x",
          {"edge_ttl": {"mode": "override_origin", "default": 30}}, "eq Api")])})
check("F4: eq (case-sensitive) -> native /Api, no case warning",
      _behavior(ir, "/Api") is not None and not any("ignores upper and lower case" in w for w in ir["metadata"]["conversion_warnings"]))
# plain wildcard w/ letters → native (behavior created) BUT a case warning recorded.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("j2" + "0" * 30, 'http.request.uri.path wildcard "/Admin/*"', "x",
          {"edge_ttl": {"mode": "override_origin", "default": 30}}, "wildcard Admin")])})
check("F4: case-insensitive wildcard -> native behavior created (converted)",
      _behavior(ir, "/Admin/*") is not None and len(_all_nc(ir)) == 0)
check("F4: case-insensitive wildcard -> case-difference warning recorded",
      any("ignores upper and lower case" in w for w in ir["metadata"].get("conversion_warnings", [])),
      f"warnings={ir['metadata'].get('conversion_warnings')}")

print("== ACCEPTANCE(r7): full_uri https -> path behavior (F5) ==")
# default VPP (redirect-to-https): https full_uri -> native /files/*.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("k1" + "0" * 30, 'http.request.full_uri wildcard "https://www.example.com/files/*"',
          "x", {"edge_ttl": {"mode": "override_origin", "default": 120}}, "https files")])})
check("F5: https full_uri under default (redirect-to-https) -> native /files/*",
      _behavior(ir, "/files/*") is not None and len(_all_nc(ir)) == 0)
# ssl=flexible changes the protocol to the origin only, so http:// requests are still redirected.
ir = _preprocess({
    "Configuration-Rules.txt": _wrap([
        _rule("k2" + "0" * 30, "true", "set_config", {"ssl": "flexible"}, "ssl flexible")]),
    "Cache-Rules.txt": _wrap([
        _rule("k3" + "0" * 30, 'http.request.full_uri wildcard "https://www.example.com/files/*"',
              "x", {"edge_ttl": {"mode": "override_origin", "default": 120}}, "https files")]),
})
check("F5: https full_uri with ssl=flexible -> native /files/*",
      _behavior(ir, "/files/*") is not None and len(_all_nc(ir)) == 0,
      f"paths={[b['path_pattern'] for b in ir['cache_behaviors']]} nc={_all_nc(ir)}")


# ── round-8 review: tri-state settings, per-header mechanism, scope kind ────────
print("== ACCEPTANCE(r8): cache eligibility is tri-state (unspecified != cache=true) ==")
# cache=false THEN a TTL-only rule (no `cache` field) must NOT re-enable caching.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("m1" + "0" * 30, "true", "x", {"cache": False}, "no-cache"),
    _rule("m2" + "0" * 30, "true", "x", {"edge_ttl": {"mode": "override_origin", "default": 60}}, "ttl only")])})
check("r8-1: cache=false then TTL-only -> stays disabled (unspecified doesn't reset)",
      _behavior(ir, "*")["cache_policy"]["caching_disabled"] is True
      and _cache_ttl(ir, "*") == 60, f"cp={_behavior(ir, '*')['cache_policy']}")
# but an EXPLICIT cache=true after cache=false DOES re-enable.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("m3" + "0" * 30, "true", "x", {"cache": False}, "no-cache"),
    _rule("m4" + "0" * 30, "true", "x", {"cache": True}, "explicit cache")])})
check("r8-1: cache=false then explicit cache=true -> re-enabled",
      _behavior(ir, "*")["cache_policy"]["caching_disabled"] is False)

print("== ACCEPTANCE(r8): cross-scope mixed header keeps its real condition (no widen) ==")
# *.html remove HSTS (rule1) + /Admin/* set HSTS (rule2): both go to CFF, and the
# SET keeps its /Admin/* condition — a /other.html request must NOT get HSTS.
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("n1" + "0" * 30, 'http.request.uri.path wildcard "*.html"', "rewrite",
          {"headers": {"Strict-Transport-Security": {"operation": "remove"}}}, "remove on html"),
    _rule("n2" + "0" * 30, 'http.request.uri.path wildcard "/Admin/*"', "rewrite",
          {"headers": {"Strict-Transport-Security": {"operation": "set", "value": "max-age=1"}}}, "set on admin")])})
_set_ops = [o for o in _resp_ops(ir, "/Admin/*")
            if o["type"] == "set_response_header" and o["params"].get("name") == "Strict-Transport-Security"]
check("r8-2: cross-scope HSTS set keeps its /Admin/* condition (not always-true)",
      len(_set_ops) == 1 and _set_ops[0].get("condition", {}).get("value") == "/Admin/*",
      f"set_ops={_set_ops}")
check("r8-2: HSTS fully in CFF, none left in native RHP",
      "Strict-Transport-Security" not in _behavior(ir, "*")["response_headers_policy"]["security_headers"]
      and "Strict-Transport-Security" not in _behavior(ir, "/Admin/*")["response_headers_policy"]["security_headers"])

print("== ACCEPTANCE(r8/P1): CORS add is non-convertible; static set is LOSSY viewer CFF ==")
# Cloudflare `add` appends a duplicate header — CloudFront has no faithful equivalent (RHP
# set-only; CFF multiValue-from-single undocumented) → non-convertible. A static `set` CORS
# header is NOT native-RHP faithful (cors_config synthesizes required fields / matches Origin
# / preflight-only; custom_headers_config rejects CORS names) → it converts to a
# viewer-response CFF marked LOSSY (set_response_header), never a native cors_config. So a
# mixed add/set yields ONE non_convertible (the add) + a CFF set op — no native cors.
for order, a, b in [("add-then-set", "add", "set"), ("set-then-add", "set", "add")]:
    ir = _preprocess({"Response-Header-Transform.txt": _wrap([
        _rule("o1" + "0" * 30, "true", "rewrite",
              {"headers": {"Access-Control-Allow-Origin": {"operation": a, "value": "*"}}}, "cors a"),
        _rule("o2" + "0" * 30, "true", "rewrite",
              {"headers": {"Access-Control-Allow-Origin": {"operation": b, "value": "https://x"}}}, "cors b")])})
    _add_nc = [n for n in _all_nc(ir) if "`add`" in n.get("reason", "")]
    _cors = _behavior(ir, "*")["response_headers_policy"]["cors"]
    _set_ops = [o for o in _resp_ops(ir, "*")
                if o["type"] == "set_response_header"
                and o["params"].get("name") == "Access-Control-Allow-Origin"]
    check(f"P1 {order}: the add op -> non_convertible; the set -> LOSSY viewer CFF (no native cors)",
          len(_add_nc) == 1 and _cors is None and len(_set_ops) == 1,
          f"add_nc={_add_nc} cors={_cors} set_ops={_set_ops}")

print("== ACCEPTANCE(r8): full_uri strict wildcard keeps case-sensitive op ==")
sys.path.insert(0, SCRIPTS)
import cdn_expr_parser as _p2  # noqa
_c_strict, _ = _p2.parse_expression('http.request.full_uri strict wildcard "https://x.com/Admin/*"')
_c_plain, _ = _p2.parse_expression('http.request.full_uri wildcard "https://x.com/Admin/*"')
check("r8-5: full_uri strict wildcard preserves strict_wildcard op",
      _c_strict.get("op") == "strict_wildcard", f"op={_c_strict.get('op')}")
check("r8-5: full_uri plain wildcard stays wildcard (case-insensitive)",
      _c_plain.get("op") == "wildcard", f"op={_c_plain.get('op')}")

print("== ACCEPTANCE(r8): case-insensitive wildcard viewer op scopes to all behaviors ==")
# A /Admin/* (case-insensitive) redirect: the case-SENSITIVE /Admin/* behavior
# won't receive /admin/x (routes to default), so the op's CFF-attach scope must be
# `*` (all behaviors), not /Admin/* — else the redirect silently never runs for the
# case variants Cloudflare matches. (scope_pattern="*" → _behavior_needs_cff attaches
# to every behavior; verified in test_dynamic_values needs_cff.)
ir = _preprocess({"Redirect-Rules.txt": _wrap([
    _rule("p1" + "0" * 30, 'http.request.uri.path wildcard "/Admin/*"', "redirect",
          {"from_value": {"status_code": 301, "preserve_query_string": False,
                          "target_url": {"value": "https://x/y"}}}, "admin redirect")])})
_redir = [o for b in ir["cache_behaviors"] for o in b["viewer_request_ops"] if o["type"] == "redirect"]
check("r8-3: case-insensitive /Admin/* redirect -> scope_pattern '*' (attach all behaviors)",
      len(_redir) == 1 and _redir[0].get("scope_pattern") == "*",
      f"redir scope={[o.get('scope_pattern') for o in _redir]}")
# control: a strict/case-sensitive path keeps its exact pattern (no over-attach).
ir = _preprocess({"Redirect-Rules.txt": _wrap([
    _rule("p2" + "0" * 30, 'http.request.uri.path strict wildcard "/Admin/*"', "redirect",
          {"from_value": {"status_code": 301, "preserve_query_string": False,
                          "target_url": {"value": "https://x/y"}}}, "strict admin redirect")])})
_redir = [o for b in ir["cache_behaviors"] for o in b["viewer_request_ops"] if o["type"] == "redirect"]
check("r8-3: strict-wildcard /Admin/* redirect -> exact scope_pattern (case-sensitive, no over-attach)",
      len(_redir) == 1 and _redir[0].get("scope_pattern") == "/Admin/*",
      f"redir scope={[o.get('scope_pattern') for o in _redir]}")


# ── CORS → viewer-response CFF (LOSSY): no native cors_config for a static set ────────
print("== ACCEPTANCE(P1): CORS `add` non-convertible; static `set` -> LOSSY viewer CFF ==")
# `add` (append duplicate) is non-convertible. A static `set` CORS header is a LOSSY
# viewer-response CFF op (native cors_config isn't a faithful static-set substitute;
# custom_headers_config rejects CORS names). So a rule set with an add on one CORS header +
# a set on another yields ONE non_convertible (the add) + a CFF set op for the set — never a
# native cors_config.
for order, (n1, o1), (n2, o2) in [
        ("add-Origin/set-Methods", ("Access-Control-Allow-Origin", "add"),
         ("Access-Control-Allow-Methods", "set")),
        ("set-Origin/add-Methods", ("Access-Control-Allow-Origin", "set"),
         ("Access-Control-Allow-Methods", "add"))]:
    ir = _preprocess({"Response-Header-Transform.txt": _wrap([
        _rule("q1" + "0" * 30, "true", "rewrite", {"headers": {n1: {"operation": o1, "value": "*"}}}, "cors 1"),
        _rule("q2" + "0" * 30, "true", "rewrite", {"headers": {n2: {"operation": o2, "value": "GET"}}}, "cors 2")])})
    _add_name = n1 if o1 == "add" else n2
    _set_name = n2 if o1 == "add" else n1
    _cors = _behavior(ir, "*")["response_headers_policy"]["cors"]
    _add_nc = [n for n in _all_nc(ir) if "`add`" in n.get("reason", "")]
    _set_ops = [o for o in _resp_ops(ir, "*")
                if o["type"] == "set_response_header" and o["params"].get("name") == _set_name]
    check(f"P1 {order}: add -> non_convertible, set -> LOSSY viewer CFF (no native cors)",
          len(_add_nc) == 1 and _cors is None and len(_set_ops) == 1,
          f"add_nc={_add_nc} cors={_cors} set_ops={_set_ops}")
# a pure-all-set CORS group → EACH header is a CFF set op; NO native cors_config emitted.
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("q3" + "0" * 30, "true", "rewrite",
          {"headers": {"Access-Control-Allow-Origin": {"operation": "set", "value": "*"},
                       "Access-Control-Allow-Methods": {"operation": "set", "value": "GET"}}}, "cors set-only")])})
_cors_ops = sorted(o["params"].get("name") for o in _resp_ops(ir, "*")
                   if o["type"] == "set_response_header"
                   and o["params"].get("name", "").startswith("Access-Control"))
check("P1: pure-set CORS group -> CFF set ops for every header, no native cors",
      _behavior(ir, "*")["response_headers_policy"]["cors"] is None
      and _cors_ops == ["Access-Control-Allow-Methods", "Access-Control-Allow-Origin"],
      f"cors_ops={_cors_ops}")

print("== ACCEPTANCE(r9): scope computed ONCE — browser_ttl / re-home reuse it ==")
# browser_ttl scoped by a case-insensitive wildcard must attach to ALL behaviors.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("r1" + "0" * 30, 'http.request.uri.path wildcard "/Admin/*"', "x",
          {"browser_ttl": {"mode": "override_origin", "default": 1000}}, "browser ttl admin")])})
_bt = [o for b in ir["cache_behaviors"] for o in b["viewer_response_ops"]
       if o["params"].get("name") == "cache-control"]
check("r9-2: browser_ttl case-insensitive wildcard -> scope_pattern '*' (not /Admin/*)",
      len(_bt) == 1 and _bt[0].get("scope_pattern") == "*", f"bt={_bt}")
# an AND of (case-insensitive wildcard path) + (header) — the wildcard leaf is
# nested; scope must STILL widen to '*'.
ir = _preprocess({"Redirect-Rules.txt": _wrap([
    _rule("r2" + "0" * 30,
          'http.request.uri.path wildcard "/Admin/*" and http.request.headers["x"] eq "1"', "redirect",
          {"from_value": {"status_code": 301, "preserve_query_string": False,
                          "target_url": {"value": "https://x/y"}}}, "and redirect")])})
_rd = [o for b in ir["cache_behaviors"] for o in b["viewer_request_ops"] if o["type"] == "redirect"]
check("r9-2: (wildcard /Admin/* AND header) redirect -> scope_pattern '*' (nested leaf caught)",
      len(_rd) == 1 and _rd[0].get("scope_pattern") == "*", f"rd={[o.get('scope_pattern') for o in _rd]}")

print("== ACCEPTANCE(r9): every configured setting accounted (inventory from original) ==")
# TTL applied, cache_reserve (never mapped) still surfaces as non_convertible.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("s1" + "0" * 30, "true", "x",
          {"edge_ttl": {"mode": "override_origin", "default": 60},
           "cache_reserve": {"eligible": True}}, "ttl + cache_reserve")])})
check("r9-3: TTL applied AND cache_reserve reported non_convertible (not silently dropped)",
      _cache_ttl(ir, "*") == 60
      and any("cache_reserve" in n.get("reason", "") for n in _all_nc(ir)), f"nc={_all_nc(ir)}")
# browser_ttl override then respect_origin (reset) -> the reset is reported, not ignored.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("s2" + "0" * 30, "true", "x", {"browser_ttl": {"mode": "override_origin", "default": 1000}}, "bttl override"),
    _rule("s3" + "0" * 30, "true", "x",
          {"browser_ttl": {"mode": "respect_origin"}, "edge_ttl": {"mode": "override_origin", "default": 60}}, "bttl reset")])})
check("r9-4: browser_ttl respect_origin (reset) reported non_convertible (not ignored)",
      any("respect_origin" in n.get("reason", "") for n in _all_nc(ir)), f"nc={_all_nc(ir)}")


# ── PHASE-1 honesty model: EXACT / LOSSY_WITH_WARNING / NON_CONVERTIBLE ─────────
def _warns(ir):
    return ir["metadata"].get("conversion_warnings", [])


def _lossy(ir):
    return [w for w in _warns(ir) if str(w).startswith("LOSSY_WITH_WARNING")]


print("== ACCEPTANCE(P1): RHP only for UNCONDITIONAL static set ==")
# unconditional static security header -> native RHP, EXACT (no nc, no lossy).
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("t1" + "0" * 30, "true", "rewrite",
          {"headers": {"X-Frame-Options": {"operation": "set", "value": "DENY"}}}, "static xfo")])})
check("P1: unconditional static set -> native RHP, EXACT (nc=0, lossy=0)",
      "X-Frame-Options" in _behavior(ir, "*")["response_headers_policy"]["security_headers"]
      and len(_all_nc(ir)) == 0 and len(_lossy(ir)) == 0)
# host-only (site-wide after routing) static set is also EXACT.
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("t2" + "0" * 30, 'http.host eq "www.example.com"', "rewrite",
          {"headers": {"X-Frame-Options": {"operation": "set", "value": "DENY"}}}, "host-only xfo")])})
check("P1: host-only static set -> native RHP, EXACT",
      "X-Frame-Options" in _behavior(ir, "*")["response_headers_policy"]["security_headers"]
      and len(_all_nc(ir)) == 0)
# a path-scoped static set is still native (RHP on that behavior) — EXACT.
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("t3" + "0" * 30, 'http.request.uri.path eq "/admin"', "rewrite",
          {"headers": {"X-Frame-Options": {"operation": "set", "value": "DENY"}}}, "path xfo")])})
check("P1: path-scoped static set -> native RHP on /admin, EXACT",
      _behavior(ir, "/admin") is not None
      and "X-Frame-Options" in _behavior(ir, "/admin")["response_headers_policy"]["security_headers"]
      and len(_all_nc(ir)) == 0)

print("== ACCEPTANCE(P1): add -> non_convertible; conditional header -> non_convertible ==")
ir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("t4" + "0" * 30, "true", "rewrite",
          {"headers": {"X-Custom": {"operation": "add", "value": "v"}}}, "add custom")])})
check("P1: `add` (append) -> non_convertible (no faithful CloudFront equivalent)",
      any("`add`" in n.get("reason", "") for n in _all_nc(ir))
      and not [o for b in ir["cache_behaviors"] for o in b["viewer_response_ops"]], f"nc={_all_nc(ir)}")

print("== ACCEPTANCE(P1): browser_ttl override -> LOSSY_WITH_WARNING (error-response gap) ==")
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("t5" + "0" * 30, "true", "x", {"browser_ttl": {"mode": "override_origin", "default": 1000}}, "bttl")])})
check("P1: browser_ttl override -> deployed (op emitted) AND flagged LOSSY (not EXACT/nc)",
      len(_lossy(ir)) == 1 and len(_all_nc(ir)) == 0
      and any(o["params"].get("name") == "cache-control"
              for b in ir["cache_behaviors"] for o in b["viewer_response_ops"]),
      f"lossy={_lossy(ir)} nc={_all_nc(ir)}")

print("== ACCEPTANCE(P1): recursive leaf inventory — nested unknown leaf reported ==")
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("t6" + "0" * 30, "true", "x",
          {"edge_ttl": {"mode": "override_origin", "default": 60},
           "cache_key": {"custom_key": {"host": {"resolved": True}}}}, "ttl+host-key")])})
check("P1: nested cache_key.custom_key.host leaf reported (TTL still applied)",
      _cache_ttl(ir, "*") == 60
      and any("host" in n.get("reason", "") for n in _all_nc(ir)), f"nc={_all_nc(ir)}")

print("== ACCEPTANCE(L4): Cloudflare query_string schema shapes don't crash preprocess ==")
# The real Cloudflare API shape is a LIST ({"include": ["*"]}); the old code assumed
# a dict and crashed preprocess FATAL. Both shapes must parse; ["*"] = all.
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("u1" + "0" * 30, "true", "x",
          {"cache": True, "cache_key": {"custom_key": {"query_string": {"include": ["*"]}}}},
          "qs list all")])})
check("L4: query_string include=['*'] (list form) -> cache_key qs=all, no crash",
      _behavior(ir, "*")["cache_policy"]["cache_key"]["query_strings"] == "all")
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("u2" + "0" * 30, "true", "x",
          {"cache": True, "cache_key": {"custom_key": {"query_string": {"include": ["a", "b"]}}}},
          "qs list whitelist")])})
check("L4: query_string include=['a','b'] (list form) -> whitelist [a,b]",
      _behavior(ir, "*")["cache_policy"]["cache_key"]["query_strings"] == "whitelist"
      and _behavior(ir, "*")["cache_policy"]["cache_key"]["query_strings_list"] == ["a", "b"])
ir = _preprocess({"Cache-Rules.txt": _wrap([
    _rule("u3" + "0" * 30, "true", "x",
          {"cache": True, "cache_key": {"custom_key": {"query_string": {"include": {"all": True}}}}},
          "qs object all")])})
check("L4: query_string include={all:true} (object form) -> qs=all",
      _behavior(ir, "*")["cache_policy"]["cache_key"]["query_strings"] == "all")

print("== ACCEPTANCE(L1): outcome-ledger inventory is stable, per-leaf, serializable ==")
# L1 builds the ledger STRUCTURES + inventory only (no conversion-decision change).
# Every action_parameter leaf becomes a value-INDEPENDENT
# (source_kind, source_id, json_pointer) source key; deterministic + JSON-safe.
_files = {
    "Cache-Rules.txt": _wrap([_rule("c" * 32, "true", "x",
        {"cache": True, "edge_ttl": {"mode": "override_origin", "default": 60},
         "cache_key": {"custom_key": {"query_string": {"include": ["*"]}}}}, "cache")]),
    "Response-Header-Transform.txt": _wrap([_rule("h" * 32, "true", "rewrite",
        {"headers": {"Strict-Transport-Security": {"operation": "set", "value": "max-age=1"}}}, "hsts")]),
    "Cloud-Connector-Rules.txt": _wrap([{"id": "f" * 32, "enabled": True,
        "expression": 'http.request.uri.path eq "/img"', "provider": "aws_s3",
        "description": "cc", "parameters": {"host": "b.s3.amazonaws.com"}}]),
}
ir = _preprocess(_files)
_inv = [tuple(k) for k in ir.get("_inventory", [])]
check("L1: per-leaf source keys for rule action_parameters (3-tuple kind/id/pointer)",
      ("rule", "c" * 32, "/edge_ttl/mode") in _inv
      and ("rule", "c" * 32, "/edge_ttl/default") in _inv
      and ("rule", "c" * 32, "/cache") in _inv
      and ("rule", "c" * 32, "/cache_key/custom_key/query_string/include") in _inv
      and ("rule", "h" * 32, "/headers/Strict-Transport-Security/value") in _inv,
      f"inv={_inv}")
# (Cloud Connector coverage is asserted more thoroughly in the L1 r2 block below.)
check("L1: source keys are value-INDEPENDENT (no =value / [] suffixes)",
      all("=" not in p and not p.endswith("[]") for _, _, p in _inv), f"inv={_inv}")
_ir2 = _preprocess(_files)
check("L1: inventory is deterministic across runs", ir.get("_inventory") == _ir2.get("_inventory"))
check("L1: inventory is JSON-serializable (list of [kind, id, pointer] triples)",
      isinstance(ir.get("_inventory"), list)
      and all(isinstance(k, list) and len(k) == 3 for k in ir.get("_inventory", [])))
# A duplicate explicit rule id is now rejected AT SOURCE-ENTRY (L2 finding-2: two units
# sharing (kind,id) would merge in the provenance resolver even when their pointers
# differ — the reconciler's per-key dup check would miss that). process_domain raises
# LedgerError, which the CLI turns into a FAILed domain. (Was: "preserved for L2 to
# reject" — that reconciler-level check is now superseded by the earlier source-entry one.)
import importlib.util as _iludup  # noqa
_psdup = _iludup.spec_from_file_location("cdn_pre_dup", os.path.join(SCRIPTS, "cdn-preprocess.py"))
_predup = _iludup.module_from_spec(_psdup); _psdup.loader.exec_module(_predup)
_dupdc = {"hostname": "www.example.com", "apex_domain": "example.com", "origin_type": "custom",
          "origin_content": "origin.example.net", "sanitized_name": "www_example_com"}
_duprules = {"cache": [
    {"id": "d" * 32, "enabled": True, "expression": "true", "action": "x",
     "action_parameters": {"cache": False}, "description": "r1"},
    {"id": "d" * 32, "enabled": True, "expression": "true", "action": "x",
     "action_parameters": {"cache": True}, "description": "r2"}]}
try:
    _predup.process_domain("www.example.com", _dupdc, _duprules, {}, {}, {})
    _dup_raised = False
except _predup.LedgerError:
    _dup_raised = True
check("L1/L2: duplicate explicit rule id -> LedgerError at source-entry (no silent merge)",
      _dup_raised)
# RFC-6901 escaping of a key containing / and ~
_escir = _preprocess({"Response-Header-Transform.txt": _wrap([
    _rule("e" * 32, "true", "rewrite", {"headers": {"X-A/B~C": {"operation": "set", "value": "v"}}}, "esc")])})
check("L1: RFC-6901 escapes ~ and / in keys (~0/~1)",
      any(p.endswith("/X-A~1B~0C/value") for _, _, p in
          [tuple(k) for k in _escir.get("_inventory", [])]),
      f"inv={[tuple(k) for k in _escir.get('_inventory', [])]}")

print("== ACCEPTANCE(L1 r2): full source coverage + empty-action + value-independent id ==")
import importlib.util as _ilu2  # noqa
_ps = _ilu2.spec_from_file_location("cdn_pre", os.path.join(SCRIPTS, "cdn-preprocess.py"))
_pre = _ilu2.module_from_spec(_ps); _ps.loader.exec_module(_pre)
# empty action_parameters -> /$action (NOT bare '')
check("L1: empty action_parameters -> /$action source unit",
      _pre._inventory_keys_for("rule", "r", {}) == [("rule", "r", "/$action")],
      f"got={_pre._inventory_keys_for('rule', 'r', {})}")
# non-dict params -> /$invalid
check("L1: non-dict action_parameters -> /$invalid",
      _pre._inventory_keys_for("rule", "r", None) == [("rule", "r", "/$invalid")])
# Cloud Connector inventory includes BOTH provider and parameters.host
ir = _preprocess({"Cloud-Connector-Rules.txt": _wrap([{"id": "f" * 32, "enabled": True,
    "expression": 'http.request.uri.path eq "/img"', "provider": "aws_s3",
    "description": "cc", "parameters": {"host": "b.s3.amazonaws.com"}}])})
_cinv = [tuple(k) for k in ir.get("_inventory", [])]
check("L1: Cloud Connector inventories BOTH provider and parameters",
      ("cloud_connector", "f" * 32, "/provider") in _cinv
      and ("cloud_connector", "f" * 32, "/parameters/host") in _cinv, f"inv={_cinv}")
# an unknown/future enabled managed transform still gets a source key
ir = _preprocess({"Managed-Transforms.txt": {"result": {
    "managed_request_headers": [{"id": "some_future_thing", "enabled": True}],
    "managed_response_headers": []}}})
check("L1: unknown enabled managed transform -> inventoried (not empty)",
      ("managed_transform", "some_future_thing", "/$action")
      in [tuple(k) for k in ir.get("_inventory", [])], f"inv={ir.get('_inventory')}")

# Bulk Redirect source id is VALUE-INDEPENDENT (round-11 r2 #3). Drive
# _process_bulk_redirects directly (bulk items load from the account dir, which the
# file-based harness doesn't populate) with a synthetic IR.
def _br_inventory(items):
    dc = {"hostname": "www.example.com", "apex_domain": "example.com",
          "origin_type": "custom", "origin_content": "o.net",
          "sanitized_name": "www_example_com"}
    _bir = _pre.make_empty_ir(dc)
    _pre.find_or_create_behavior(_bir, "*", dc, "o.net")
    _pre._process_bulk_redirects(_bir, "www.example.com", "example.com",
                                 {"mylist": items}, dc, "o.net")
    return [tuple(k) for k in _bir.get("_inventory", [])]
# no item id → fallback list_name#index; changing source_url must NOT change the id
_noid_a = _br_inventory([{"redirect": {"source_url": "www.example.com/a", "target_url": "https://x/a"}}])
_noid_b = _br_inventory([{"redirect": {"source_url": "www.example.com/CHANGED", "target_url": "https://x/a"}}])
check("L1: bulk redirect fallback id is list_name#index (value-independent of source_url)",
      any(k[:2] == ("bulk_redirect", "mylist#0") for k in _noid_a)
      and {k[1] for k in _noid_a if k[0] == "bulk_redirect"} ==
          {k[1] for k in _noid_b if k[0] == "bulk_redirect"},
      f"a={_noid_a} b={_noid_b}")
# an explicit item id is used as the source id
_withid = _br_inventory([{"id": "item-42",
                          "redirect": {"source_url": "www.example.com/a", "target_url": "https://x/a"}}])
check("L1: bulk redirect uses the item's own id when present",
      any(k[:2] == ("bulk_redirect", "item-42") for k in _withid), f"inv={_withid}")


if __name__ == "__main__":
    print()
    if FAILURES:
        print(f"FAILED: {len(FAILURES)} check(s)")
        for label, _ in FAILURES:
            print(f"  - {label}")
        sys.exit(1)
    print("All native-placement checks passed.")

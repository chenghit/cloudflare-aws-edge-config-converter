#!/usr/bin/env python3
"""CDN JS validator — deterministic Python replacement for Stage 9 LLM.

Validates generated CloudFront Function JS and Lambda@Edge handlers.
Checks: forbidden syntax, required structure, IR coverage, KVS consistency, size.

Usage:
    python3 cdn-validate-js.py <output_dir>
"""
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdn_common import (QUOTA_RAISE, QUOTA_REDESIGN, QUOTA_TAGS,
                        load_summary_or_fatal, emit_result)

CFF_SIZE_LIMIT = 10240
LAMBDA_SIZE_LIMIT = 1_048_576  # 1 MB

FORBIDDEN_PATTERNS = [
    (r"\?\.", "optional chaining (?.)"),
    (r"\bconst\s*\{", "object destructuring (const {)"),
    (r"\blet\s*\{", "object destructuring (let {)"),
    (r"\bconst\s*\[", "array destructuring (const [)"),
    (r"\blet\s*\[", "array destructuring (let [)"),
    (r"\bPromise\.all\b", "Promise.all"),
    (r"\bPromise\.any\b", "Promise.any"),
    (r"\.then\s*\(", ".then()"),
    (r"\.catch\s*\(", ".catch()"),
]


def validate_domain(ir, output_dir, manifest=None):
    """Validate JS files for a single domain. Returns validation report dict."""
    hostname = ir["metadata"]["hostname"]
    sanitized = ir["metadata"]["sanitized_name"]
    domain_dir = os.path.join(output_dir, "terraform", "domains", sanitized)
    functions_dir = os.path.join(domain_dir, "functions")
    lambda_dir = os.path.join(domain_dir, "lambda")

    checks = []

    # Resolve JS file paths via dedup manifest (shared or independent)
    vr_path = None
    vresp_path = None

    if manifest:
        cfg = manifest.get("domain_config", {}).get(sanitized, {})
        vr_cfg = cfg.get("viewer_request", {})
        vresp_cfg = cfg.get("viewer_response", {})

        if vr_cfg.get("mode") == "shared":
            for sf in manifest.get("shared_functions", []):
                if sf["name"] == vr_cfg["name"] and sf["event_type"] == "viewer_request":
                    vr_path = os.path.join(output_dir, "terraform", sf["file"])
                    break
        elif vr_cfg.get("mode") == "independent":
            vr_path = os.path.join(functions_dir, f"{sanitized}_viewer_request.js")

        if vresp_cfg.get("mode") == "shared":
            for sf in manifest.get("shared_functions", []):
                if sf["name"] == vresp_cfg["name"] and sf["event_type"] == "viewer_response":
                    vresp_path = os.path.join(output_dir, "terraform", sf["file"])
                    break
        elif vresp_cfg.get("mode") == "independent":
            vresp_path = os.path.join(functions_dir, f"{sanitized}_viewer_response.js")
    else:
        # No manifest — legacy mode (pre-dedup)
        vr_path = os.path.join(functions_dir, f"{sanitized}_viewer_request.js")
        vresp_path = os.path.join(functions_dir, f"{sanitized}_viewer_response.js")

    if not vr_path or not os.path.exists(vr_path):
        checks.append({"name": "file_exists", "status": "FAIL", "detail": f"Missing viewer_request JS: {vr_path}"})
        return _report(hostname, "FAIL", checks)

    with open(vr_path) as f:
        vr_js = f.read()

    # 1. Forbidden syntax
    forbidden_found = []
    for pattern, desc in FORBIDDEN_PATTERNS:
        if re.search(pattern, vr_js):
            forbidden_found.append(desc)
    checks.append({
        "name": "forbidden_syntax",
        "status": "FAIL" if forbidden_found else "PASS",
        "detail": ", ".join(forbidden_found) if forbidden_found else None,
    })

    # Read viewer_response JS up front (if any) so broken-output tripwires can
    # scan it too — a dropped value or leaked field can occur in a response op
    # (set_response_header, redirect condition) just as in a request op.
    vresp_js = ""
    if vresp_path and os.path.exists(vresp_path):
        with open(vresp_path) as f:
            vresp_js = f.read()

    # 2. Required structure
    struct_issues = []
    needs_cf_import = "cf.kvs(" in vr_js or "cf.updateRequestOrigin(" in vr_js
    if needs_cf_import and "import cf from 'cloudfront'" not in vr_js:
        struct_issues.append("Missing: import cf from 'cloudfront'")
    if "async function handler(event)" not in vr_js and "async function handler (event)" not in vr_js:
        struct_issues.append("Missing: async function handler(event)")
    if "return request" not in vr_js and "return {statusCode" not in vr_js:
        struct_issues.append("Missing: return request or return response")
    struct_issues.extend(_broken_output_signatures(vr_js, vresp_js))
    checks.append({
        "name": "required_structure",
        "status": "FAIL" if struct_issues else "PASS",
        "detail": "; ".join(struct_issues) if struct_issues else None,
    })

    # 3. IR coverage
    all_ops = []
    for beh in ir.get("cache_behaviors", []):
        all_ops.extend(beh.get("viewer_request_ops", []))
    coverage_issues = []
    for op in all_ops:
        op_type = op.get("type", "")
        if op_type == "redirect" and "statusCode" not in vr_js and "statusCode:" not in vr_js:
            coverage_issues.append(f"redirect op missing statusCode")
        elif op_type == "rewrite":
            params = op.get("params", {})
            # FIELD PRESENCE, not truthiness (round-26 finding 5): a rewrite op carries Lowered
            # values (path_lowered / query_lowered). A clear-query is a query_lowered whose
            # empty_behavior is clear_query — no separate param — so presence of query_lowered
            # alone means "wants a querystring assignment" (covers empty-string + clear cases the
            # old bool(new_query) missed).
            wants_path = "path_lowered" in params
            wants_query = "query_lowered" in params
            if wants_path and "request.uri =" not in vr_js and "request.uri=" not in vr_js:
                coverage_issues.append("rewrite op missing request.uri assignment")
            # Look for the ASSIGNMENT (`request.querystring =`), not a bare
            # `request.querystring` read — the bulk_redirect template reads
            # `_qs(request.querystring)`, which would otherwise mask a dropped
            # query rewrite on any domain that also has bulk redirects.
            if wants_query and "request.querystring =" not in vr_js and "request.querystring=" not in vr_js:
                coverage_issues.append("rewrite op missing request.querystring assignment")
        elif op_type == "origin_override":
            # origin_override is always in the viewer-request CFF via
            # cf.updateRequestOrigin (viewer events are CFF-only — never
            # escalated to Lambda@Edge).
            if "updateRequestOrigin" not in vr_js:
                coverage_issues.append("origin_override missing updateRequestOrigin in CFF")
        elif op_type == "bulk_redirect" and "redirect:" not in vr_js:
            coverage_issues.append(f"bulk_redirect missing KVS lookup")
    checks.append({
        "name": "ir_coverage",
        "status": "FAIL" if coverage_issues else "PASS",
        "ops_checked": len(all_ops),
        "detail": "; ".join(coverage_issues) if coverage_issues else None,
    })

    # 4. KVS consistency. cf.kvs() emission is PER-HANDLER (a response-only KVS
    # need puts cf.kvs() in viewer_response.js, not viewer_request.js), so check
    # BOTH handlers — testing only vr_js would spuriously FAIL a response-only
    # KVS domain and abort the pipeline.
    # Validate each handler is SELF-consistent: it declares `cf.kvs()` iff it
    # actually reads `kvsHandle`. This is drift-proof — it doesn't compare
    # against the domain-wide kvs_requirements flag (which is per-domain, while
    # emission is per-handler, so a response-only need would false-FAIL a
    # vr_js-only check). A handle declared-but-unused, or used-but-undeclared
    # (ReferenceError), is the real defect to catch.
    kvs_issues = []
    for label, js in (("viewer_request", vr_js), ("viewer_response", vresp_js)):
        if not js:
            continue
        declares = "cf.kvs(" in js
        # "uses" = kvsHandle referenced OUTSIDE its own declaration. The handle
        # is emitted as `const kvsHandle = cf.kvs();`, and that line itself
        # contains the token "kvsHandle" — so strip the whole declaration before
        # looking, not just the `cf.kvs(` call (stripping only the call leaves
        # `const kvsHandle = )`, whose "kvsHandle" made `uses` always True and
        # the declared-but-unused arm dead).
        without_decl = re.sub(r"const\s+kvsHandle\s*=\s*cf\.kvs\([^)]*\)\s*;?", "", js)
        uses = "kvsHandle" in without_decl
        if uses and not declares:
            kvs_issues.append(f"{label}: uses kvsHandle without cf.kvs() (ReferenceError)")
        if declares and not uses:
            kvs_issues.append(f"{label}: declares cf.kvs() but never uses kvsHandle")
    checks.append({
        "name": "kvs_consistency",
        "status": "FAIL" if kvs_issues else "PASS",
        "detail": "; ".join(kvs_issues) if kvs_issues else None,
    })

    # 5. Size limit
    vr_size = len(vr_js.encode("utf-8"))
    size_ok = vr_size <= CFF_SIZE_LIMIT
    checks.append({
        "name": "size_limit",
        "status": "PASS" if size_ok else "FAIL",
        "bytes": vr_size,
        "detail": f"{vr_size} bytes exceeds {CFF_SIZE_LIMIT}" if not size_ok else None,
    })

    # Validate viewer_response.js if exists (vresp_js already read above)
    if vresp_path and os.path.exists(vresp_path):
        resp_issues = []
        for pattern, desc in FORBIDDEN_PATTERNS:
            if re.search(pattern, vresp_js):
                resp_issues.append(desc)
        if "return response" not in vresp_js:
            resp_issues.append("Missing: return response")
        checks.append({
            "name": "viewer_response",
            "status": "FAIL" if resp_issues else "PASS",
            "detail": "; ".join(resp_issues) if resp_issues else None,
        })

    # Validate the Lambda@Edge origin-RESPONSE handler if present (the only L@E
    # this tool emits — default-cache/custom-error origin-response; viewer events
    # are CFF-only, so there is no origin-request handler to validate).
    le_resp_path = os.path.join(lambda_dir, "default_cache_origin_response.js")
    if os.path.exists(le_resp_path):
        with open(le_resp_path) as f:
            le_js = f.read()
        le_issues = []
        if "exports.handler" not in le_js:
            le_issues.append("Missing: exports.handler")
        if "callback(null, response)" not in le_js and "callback(null, request)" not in le_js:
            le_issues.append("Missing: callback(null, ...)")
        le_size = len(le_js.encode("utf-8"))
        if le_size > LAMBDA_SIZE_LIMIT:
            le_issues.append(f"Size {le_size} exceeds Lambda@Edge limit")
        checks.append({
            "name": "lambda_origin_response",
            "status": "FAIL" if le_issues else "PASS",
            "detail": "; ".join(le_issues) if le_issues else None,
        })

    overall = "FAIL" if any(c["status"] == "FAIL" for c in checks) else "PASS"
    return _report(hostname, overall, checks)


def _broken_output_signatures(*js_sources):
    """Scan generated JS for signatures of a silently-lost action value.

    Applied to BOTH the viewer-request and viewer-response JS (a redirect to an
    empty Location, a rewrite to an empty URI, or a leaked no-source field can
    appear in either handler).

    These signatures are coupled to _generate_op_js's emit format in
    cdn-generate-js.py: the redirect body (`location: {value: ...}`), the
    rewrite assignment (`request.uri = ...`), and the `no CloudFront source
    for` leak marker emitted by _dyn_field_to_js / _resolve_expression_value.
    The leak marker is a stable contract shared with the generator; the two
    empty-value signatures track the redirect/rewrite emit format — if that
    format changes, update these.
    """
    issues = []
    combined = "\n".join(js_sources)
    if "location: {value: ''}" in combined:
        issues.append("redirect emits empty Location value")
    if "request.uri = '';" in combined:
        issues.append("rewrite emits empty request.uri")
    if "no CloudFront source for" in combined:
        issues.append("unresolved Cloudflare field leaked into JS")
    return issues


def _report(hostname, overall, checks):
    return {
        "hostname": hostname,
        "overall_status": overall,
        "checks": [{k: v for k, v in c.items() if v is not None} for c in checks],
    }


def deploy_block_decision(warnings):
    """Classify quota warnings into a deploy-block decision (round-14 finding 2). BOTH a
    QUOTA-REDESIGN (HARD limit) and a QUOTA-RAISE (raisable, but deploy is blocked until the
    increase is granted) make the artifact NOT deployable as-is → STATUS: BLOCKED. They differ
    only in the fix:
      REDESIGN → ACTION FIX          (reduce/redesign the source; no quota bump exists)
      RAISE    → ACTION REQUEST_QUOTA (request the increase, then deploy unchanged)
    A run with BOTH is treated as FIX (the redesign is the harder blocker and must happen
    regardless). Pure function of the warnings list so it's unit-testable without a pipeline.
    Returns a dict: {blocked, redesign, raise_, action, items}."""
    redesign = [w for w in warnings if str(w).startswith(QUOTA_REDESIGN)]
    raise_ = [w for w in warnings if str(w).startswith(QUOTA_RAISE)]
    blocked = bool(redesign or raise_)
    action = "FIX" if redesign else ("REQUEST_QUOTA" if raise_ else None)
    return {"blocked": blocked, "redesign": redesign, "raise_": raise_,
            "action": action, "items": redesign + raise_}


def main():
    if len(sys.argv) < 2:
        print("Usage: cdn-validate-js.py <output_dir>", file=sys.stderr)
        sys.exit(2)

    output_dir = sys.argv[1]
    ir_dir = os.path.join(output_dir, "ir", "final")
    val_dir = os.path.join(output_dir, "ir", "validation", "js")
    os.makedirs(val_dir, exist_ok=True)

    if not os.path.isdir(ir_dir):
        emit_result("FATAL", ACTION="FIX", CONTEXT=f"IR directory not found: {ir_dir}")

    ir_files = sorted(Path(ir_dir).glob("*.json"))
    if not ir_files:
        emit_result("FATAL", ACTION="FIX", CONTEXT=f"No IR files found in {ir_dir}")

    # Load manifest once (if exists)
    manifest_path = os.path.join(output_dir, "ir", "cff_dedup_manifest.json")
    manifest = None
    if os.path.exists(manifest_path):
        with open(manifest_path) as f:
            manifest = json.load(f)

    results = []
    s3_hosts = []  # hosts with an S3 origin — need a manual bucket-policy step
    for ir_file in ir_files:
        with open(ir_file) as f:
            ir = json.load(f)
        report = validate_domain(ir, output_dir, manifest)
        hostname = report["hostname"]
        if any(b.get("origin", {}).get("s3_origin") for b in ir.get("cache_behaviors", [])):
            s3_hosts.append(hostname)
        # Write per-domain report
        report_path = os.path.join(val_dir, f"{hostname}-v3.json")
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)
        results.append(report)
        print(f"[VALIDATE] {hostname}: {report['overall_status']}", file=sys.stderr)

    pass_count = sum(1 for r in results if r["overall_status"] == "PASS")
    fail_count = sum(1 for r in results if r["overall_status"] == "FAIL")

    # A CloudFront OAC is only half of S3 access — the user MUST also add an S3
    # bucket policy allowing the distribution, or every request 403s. The
    # converter can't do it (the bucket may be in another account, and the
    # distribution ARN isn't known until apply). Surface it so the agent tells
    # the user and doesn't report "done" on an S3 domain that will 403. It becomes
    # one step of the POST_ACTION value; emit_result owns all indentation.
    s3_step = ""
    if s3_hosts:
        s3_step = (
            f"MANDATORY MANUAL STEP for {len(s3_hosts)} S3-origin domain(s) "
            f"({', '.join(s3_hosts)}): the generated OAC is only the CloudFront side. "
            f"After `terraform apply`, the user MUST add an S3 bucket policy allowing "
            f"cloudfront.amazonaws.com with the distribution ARN (AWS:SourceArn), or S3 "
            f"returns 403 for every request. The exact policy JSON is in migration-report.html "
            f"('S3 bucket policy'). Tell the user this is required. "
            f"(S3 website-endpoint origins instead need public read access — no OAC.)")

    # Build the DEPLOY_SUMMARY from cdn_summary.json (written by cdn-finalize +
    # cdn-generate-js). This is the LAST thing the agent sees for the CDN
    # pipeline, so every deploy concern must be here — intermediate step RESULTs
    # get diluted by later steps (esp. report translation).
    # cdn_summary.json is written by cdn-finalize (Stage 5) and augmented by
    # cdn-generate-js (Stage 8) — both run before this final step, so it MUST be
    # present and readable here. Defaulting to {} on failure would silently drop
    # every deploy concern — including a deploy-blocking QUOTA-REDESIGN — and
    # still print STATUS: OK. Fail LOUD instead: a hidden hard-limit breach is
    # far worse than a noisy stop.
    # Shape-validate via the shared loader (dict + warnings-is-list). A malformed
    # summary — literal null, a list, or {"warnings": null/"str"} — would else
    # crash the _s.get / warnings iteration below with no result block, or (for a
    # string warnings) silently drop a QUOTA-REDESIGN blocker and print OK. Fail
    # LOUD instead: a hidden hard-limit breach is far worse than a noisy stop.
    _s, _ctx = load_summary_or_fatal(output_dir)
    if _ctx is not None:
        emit_result("FATAL", ACTION="FIX",
                    CONTEXT=f"{_ctx} — it carries the deploy summary and any quota "
                            f"blockers. Re-run Stage 5 (cdn-finalize) and Stage 8 "
                            f"(cdn-generate-js) before this step. Refusing to report "
                            f"STATUS: OK without it.")
    # Record the outcome: generate-report.py reads it, and its absence marks an
    # unfinished run (cdn-finalize rewrites the summary without it).
    _s["js_validation"] = {"passed": pass_count, "failed": [
        {"hostname": r["hostname"],
         "checks": [c["name"] for c in r["checks"] if c["status"] == "FAIL"]}
        for r in results if r["overall_status"] == "FAIL"]}
    with open(os.path.join(os.path.expanduser(output_dir), "ir", "cdn_summary.json"), "w") as f:
        json.dump(_s, f, indent=2, ensure_ascii=False)
    # _s is a validated dict (possibly empty). The stats line only renders when
    # the summary actually carries the fields — an empty-but-valid {} shouldn't
    # surface a literal "Domains: ?, unique policies: ?…" line. The ACM blocker
    # and redesign scan below run unconditionally either way.
    summary_lines = []
    if _s.get("domains") is not None:
        summary_lines.append(f"Domains: {_s.get('domains')}, unique policies: "
                             f"{_s.get('total_policies','?')}, CFF: {_s.get('cff_dedup','?')}, "
                             f"KVS stores: {_s.get('kvs_total','?')}")
    if _s.get("non_convertible_items"):
        summary_lines.append(f"{_s['non_convertible_items']} non-convertible item(s) — "
                             f"see migration-report.html.")
    if _s.get("skipped_domains"):
        summary_lines.append(f"SKIPPED domains: {', '.join(_s['skipped_domains'])}")
    # Warnings from cdn-finalize / cdn-generate-js already carry their own action
    # tag (QUOTA-RAISE = raise the quota then deploy; QUOTA-REDESIGN = HARD limit,
    # deploy blocked until the source is redesigned). Pass them through verbatim —
    # do NOT re-prefix — so the tag reaches the agent.
    for w in _s.get("warnings", []):
        summary_lines.append(w if w.startswith(QUOTA_TAGS) else f"QUOTA/WARNING — {w}")
    # Deploy-block decision (finding 2): BOTH QUOTA-REDESIGN (HARD) and QUOTA-RAISE
    # (raisable, but blocked until granted) make the artifact undeployable as-is →
    # STATUS: BLOCKED, differing only in ACTION (FIX vs REQUEST_QUOTA). One shared,
    # unit-testable classifier so the ---RESULT--- status can't drift from the report's
    # "deploy blocked" wording.
    _block = deploy_block_decision(_s.get("warnings", []))
    # Ignored-feature summary for the RESULT (Block 3): active Cloudflare features CloudFront won't
    # get — a SEPARATE axis from STATUS and COMPLETENESS. Count + a truncated name list; the full
    # breakdown (native / waf / unknown buckets + evidence files) lives in cdn_summary.json.
    _ign = _s.get("ignored_features", {})
    _ign_count = _ign.get("active_abandoned_count", 0)
    _ign_names = ", ".join(_ign.get("active_abandoned", [])) or "none"
    if len(_ign_names) > 200:
        _ign_names = _ign_names[:197] + "… (full list in cdn_summary.json)"
    # ACM is the hardest prerequisite: each distribution reads its cert ARN from a
    # cert_arn_<san> variable, and an empty value FAILS `terraform plan` (a var
    # validation naming the exact SAN coverage the host needs). This is a deploy
    # blocker for EVERY CDN deployment — always surface it. NOTE: a `*.apex`
    # wildcard does NOT cover a multi-level subdomain (app.eu.apex needs
    # *.eu.apex); run resolve-certs.py, which matches by real SAN coverage.
    summary_lines.append("PRE-DEPLOY BLOCKER — every distribution needs an ISSUED us-east-1 "
                         "(N. Virginia) ACM certificate whose SAN COVERS its host BEFORE "
                         "`terraform apply`. A `*.apex` wildcard covers one label only — a "
                         "multi-level subdomain (e.g. app.eu.apex) needs its own *.eu.apex SAN. "
                         "Run `cd terraform && ./resolve-certs.py` to fill each domain's "
                         "cert_arn from ACM by SAN coverage into its certs.auto.tfvars.json "
                         "(override with `-var cert_arn_<san>=...`); it lists exactly what to "
                         "provision if any host is uncovered. CloudFront only accepts us-east-1 certs.")
    # Gate on the SAME local signal (s3_step, from s3_hosts) that gates the
    # POST_ACTION step below — one source of truth, so the "See POST_ACTION"
    # reference can never dangle (the two used to be driven by separate signals:
    # the summary flag here vs s3_hosts there, which could disagree).
    if s3_step:
        summary_lines.append("PRE-DEPLOY ACTION — S3-origin domains need a manual S3 bucket "
                             "policy for the CloudFront OAC (else 403); policy JSON in "
                             "migration-report.html. See POST_ACTION.")

    # POST_ACTION is a scalar: first line is the mandatory-and-ordered directive,
    # then dynamically-numbered steps as continuation lines (emit_result indents
    # them). Built ONCE and used on every terminal path — OK, BLOCKED, and ERROR
    # — so the report/ACM/S3 directives are relayed with the same rigor whether
    # or not a domain failed JS validation.
    steps = [
        "REPORT the full DEPLOY_SUMMARY above to the user — every line — as the CDN completion summary."
        " QUOTA-RAISE line(s) mean the conversion is correct but deploy is blocked until the user"
        " requests that quota increase; relay each one so the user can raise it before applying.",
        "Before ANY `terraform apply`, confirm with the user that ACM certificates are"
        " already ISSUED in us-east-1 for every custom domain (see the PRE-DEPLOY BLOCKER line)."
        " If not, tell them to provision + validate them first — apply will fail otherwise.",
    ]
    if s3_step:
        steps.append(s3_step)
    steps.append(
        "Run generate-report.py to write migration-report.html (SKILL.md Step 4).")
    # Number them here so every step (incl. the S3 one) is numbered and the count
    # is correct regardless of which optional steps are present.
    post_action = "Do ALL of the following, in order:\n" + "\n".join(
        f"{i}. {s}" for i, s in enumerate(steps, 1))

    if fail_count == 0:
        fields = {"DOMAINS": len(results), "PASSED": pass_count,
                  # CONVERSION completeness (from cdn-finalize's ledger scan) — SEPARATE from STATUS:
                  # COMPLETE_EXACT = every claim EXACT; PARTIAL_WITH_NC = some NC/LOSSY. An expected
                  # NC does NOT flip STATUS (a completed run stays OK); this field carries the "some
                  # source wasn't converted, read the report" signal without conflating it with a
                  # deploy/execution problem.
                  "COMPLETENESS": _s.get("completeness", "UNKNOWN"),
                  "IGNORED_FEATURES": _ign_count,
                  "IGNORED_FEATURE_NAMES": _ign_names,
                  "DEPLOY_SUMMARY": summary_lines}
        if _block["blocked"]:
            # A quota breach (HARD redesign OR raisable-but-ungranted) → structural
            # STATUS: BLOCKED (per SCRIPT_STANDARDS, same class as the WAF hard-cap
            # block), not a free-text note under OK. Exit stays 0: the JS is valid and
            # the pipeline completed; BLOCKED carries the "don't deploy" signal. ACTION
            # distinguishes the fix: FIX (redesign) vs REQUEST_QUOTA (raise, finding 2).
            fields["BLOCKED_COUNT"] = len(_block["items"])
            fields["BLOCKED_ITEMS"] = _block["items"]
            fields["ACTION"] = _block["action"]
            if _block["redesign"]:
                fields["CONTEXT"] = (
                    "The Terraform was generated and the JS is valid, but the item(s) above "
                    "breach a HARD CloudFront limit (not raisable via Service Quotas/Support). "
                    "Deploy will be REJECTED as-is. Do NOT `terraform apply` — reduce/redesign "
                    "the named item in the source Cloudflare config (e.g. split KVS data across "
                    "stores), then re-run." + (
                        " Some items are also raisable quotas (QUOTA-RAISE) — request those "
                        "increases too, but the redesign above is required regardless."
                        if _block["raise_"] else ""))
            else:
                fields["CONTEXT"] = (
                    "The Terraform was generated and the JS is valid, but the item(s) above "
                    "exceed a DEFAULT CloudFront quota. The conversion is correct and deploys "
                    "UNCHANGED once the quota is raised — but do NOT `terraform apply` until "
                    "the increase is granted (deploy would be rejected meanwhile). Request the "
                    "increase (see each QUOTA-RAISE line for where), then apply. If the account "
                    "ALREADY has a sufficient quota, re-run cdn-finalize with --csp-quota N to "
                    "declare it and clear this block.")
            fields["POST_ACTION"] = post_action
            emit_result("BLOCKED", **fields)
        else:
            fields["POST_ACTION"] = post_action
            emit_result("OK", **fields)
    else:
        failed_items = [
            f"{r['hostname']}: {', '.join(c['name'] + '=' + c['status'] for c in r['checks'] if c['status'] == 'FAIL')}"
            for r in results if r["overall_status"] == "FAIL"
        ]
        # A JS-validation failure on one domain must NOT bury a deploy blocker on
        # another: carry DEPLOY_SUMMARY here too, and if a quota breach (redesign OR
        # raise) exists surface it as structured BLOCKED_ITEMS (it survives fixing the
        # failed domains, so the agent must see it).
        fields = {"PASSED": pass_count, "FAILED": fail_count,
                  "COMPLETENESS": _s.get("completeness", "UNKNOWN"),
                  "IGNORED_FEATURES": _ign_count,
                  "FAILED_ITEMS": failed_items, "ACTION": "FIX",
                  "CONTEXT": f"{fail_count} domain(s) failed JS validation"}
        if _block["blocked"]:
            fields["BLOCKED_COUNT"] = len(_block["items"])
            fields["BLOCKED_ITEMS"] = _block["items"]
            fields["BLOCKED_NOTE"] = (
                "A CloudFront quota is exceeded (see BLOCKED_ITEMS): "
                + ("HARD limit(s) requiring source redesign" if _block["redesign"] else "")
                + (" and " if _block["redesign"] and _block["raise_"] else "")
                + ("raisable quota(s) requiring a quota increase" if _block["raise_"] else "")
                + ". Independent of the JS failures above — even after those are fixed, do NOT "
                "deploy until this is resolved. Report this to the user.")
        fields["DEPLOY_SUMMARY"] = summary_lines
        # Same POST_ACTION as the OK/BLOCKED paths: even with a domain failing JS
        # validation, the ACM/quota/S3 directives (and any "See POST_ACTION"
        # reference in DEPLOY_SUMMARY) must be relayed with equal rigor for the
        # domains that DID pass and will be deployed once the failures are fixed.
        fields["POST_ACTION"] = post_action
        emit_result("ERROR", **fields)


if __name__ == "__main__":
    main()

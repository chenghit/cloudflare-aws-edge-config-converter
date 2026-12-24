#!/usr/bin/env python3
"""cdn-finalize.py — Stage 5: Sort, dedup, and finalize IR.

Usage:
    python3 cdn-finalize.py <output_dir> [skipped_domains_json]

Exit codes: 0 = OK, 1 = error.
"""
import json, sys, os, hashlib, copy, re, shutil
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cdn_expr_parser import CACHE_BYPASS_HEADER, custom_orps, orp_header_union
from cdn_common import (QUOTA_RAISE, QUOTA_REDESIGN,
                        emit_result, pattern_contains, _bad_source_key)
from cdn_rhp_capabilities import CSP_DEFAULT_QUOTA, CSP_MAX_LEN, validate_csp_quota


def _nbytes(v):
    """UTF-8 byte length of a value. str()-coerces first so a non-str (a KVS
    value should be str after coercion at the store point, but be defensive)
    can't raise AttributeError on .encode()."""
    return len(str(v).encode("utf-8"))


def _combined_name_len(*name_lists):
    """Total character length of all query-string / header / cookie NAMES in a
    policy — CloudFront caps this at 1024 (a HARD limit). Each arg is a list of
    names (str) or, for headers stored as dicts, entries with a 'name'/'key'."""
    total = 0
    for names in name_lists:
        for n in names or []:
            if isinstance(n, str):
                total += len(n)
            elif isinstance(n, dict):
                total += len(n.get("name") or n.get("key") or "")
    return total


def sort_behaviors(behaviors):
    """Order ordered behaviors MOST-SPECIFIC-FIRST and assign precedence. Uses the
    exact containment primitive (shared with the scaffold, single source of truth):
    if pattern A contains B (A broader) then B must precede A, else CloudFront's
    first-match would let A shadow B. The old `specificity_score` heuristic was
    `?`-blind and prefix-only; this handles `*`/`?`/`*.ext` correctly and can't
    diverge from the scaffold's emission order."""
    default = None
    rest = []
    for b in behaviors:
        if b["path_pattern"] == "*":
            default = b
        else:
            rest.append(b)

    # Stable insertion under the containment partial order: place each behavior
    # BEFORE the first already-placed one that CONTAINS it (so the narrower wins).
    ordered = []
    for b in rest:
        bp = b["path_pattern"]
        idx = len(ordered)
        for i, placed in enumerate(ordered):
            pp = placed["path_pattern"]
            if pattern_contains(pp, bp) and not pattern_contains(bp, pp):
                idx = i
                break
        ordered.insert(idx, b)

    for i, b in enumerate(ordered):
        b["precedence"] = i + 1
    if default:
        default["precedence"] = 999
        ordered.append(default)
    return ordered


def detect_shadows(behaviors):
    """Detect shadowed rules. Returns list of warning strings."""
    warnings = []
    for i, a in enumerate(behaviors):
        for j, b in enumerate(behaviors):
            if i >= j:
                continue
            if a["precedence"] >= b["precedence"]:
                continue
            # Check if A's path_pattern covers B's
            a_types = {op["type"] for op in a.get("viewer_request_ops", [])}
            b_types = {op["type"] for op in b.get("viewer_request_ops", [])}
            shadow_types = {"redirect", "origin_override"}
            if not (a_types & shadow_types) or not (b_types & shadow_types):
                continue
            if _path_covers(a["path_pattern"], b["path_pattern"]):
                b["shadowed"] = True
                b.setdefault("non_convertible", []).append({
                    "type": "shadowed_rule",
                    "reason": (
                        f"Rule potentially shadowed by cache_behavior with "
                        f"path_pattern='{a['path_pattern']}' (precedence={a['precedence']}). "
                        f"This rule may never be evaluated in CloudFront. Review manually."
                    ),
                    "cf_source_rule": "",
                    "description": f"Shadowed by {a['path_pattern']}",
                })
                warnings.append(
                    f"{b['path_pattern']} potentially shadowed by {a['path_pattern']}"
                )
    return warnings


def _path_covers(a_pat, b_pat):
    """True if path pattern A covers (is a superset of) B — every request matching
    B also matches A. Uses the exact CloudFront-glob primitive (handles `*` across
    `/`, `?`, extension patterns like `*.js`), the single source of truth shared
    with placement/scaffold; the old prefix-string heuristic missed those."""
    return pattern_contains(a_pat, b_pat)


def normalize_policy(policy):
    """Normalize a policy object for hashing."""
    def _normalize(obj):
        if isinstance(obj, float) and obj == int(obj):
            return int(obj)
        if isinstance(obj, dict):
            return {k: _normalize(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_normalize(v) for v in obj]
        return obj
    return _normalize(policy)


def add_switched_off_policies(all_irs):
    """The cache policy a behavior uses when the user sets `cloudflare_default_caching = false`:
    no function, so no bypass header in the key, and nothing is cached unless the origin sends
    Cache-Control."""
    for ir in all_irs:
        for beh in ir["cache_behaviors"]:
            if beh.get("cache_decision") == "default_caching":
                off = copy.deepcopy(beh["cache_policy"])
                off["ttl"]["default"] = 0
                off["cache_key"]["headers"].remove(CACHE_BYPASS_HEADER)
                beh["cache_policy_switched_off"] = off


def dedup_policies(all_irs):
    """Deduplicate policies across all domains.

    Returns (dedup_manifest, updated_irs).
    """
    manifest = {}  # policy_id → {hash, type, count, sample_hostname, config}
    hash_to_id = {}  # full_hash → policy_id
    prefix_counts = {}  # 8-char prefix → count (for collision handling)

    policy_keys = [
        ("cache_policy", "cache_policy_id"),
        ("cache_policy_switched_off", "cache_policy_switched_off_id"),
        ("origin_request_policy", "origin_request_policy_id"),
        ("response_headers_policy", "response_headers_policy_id"),
    ]

    for ir in all_irs:
        hostname = ir["metadata"]["hostname"]
        for beh in ir["cache_behaviors"]:
            for orig_key, ref_key in policy_keys:
                if orig_key not in beh:
                    continue
                policy = normalize_policy(beh[orig_key])

                # Skip empty RHP — no Terraform resource needed
                if orig_key == "response_headers_policy":
                    if (not policy.get("security_headers") and
                        not policy.get("custom_headers") and
                        not policy.get("cors") and
                        not policy.get("remove_headers")):
                        del beh[orig_key]
                        beh[ref_key] = None
                        continue

                # Skip all-none ORP — omitting ORP is equivalent
                if orig_key == "origin_request_policy":
                    fwd = policy.get("forward", {})
                    if (fwd.get("headers") == "none" and
                        fwd.get("cookies") == "none" and
                        fwd.get("query_strings") == "none"):
                        del beh[orig_key]
                        beh[ref_key] = None
                        continue

                policy_json = json.dumps(policy, sort_keys=True, separators=(",", ":"))
                full_hash = hashlib.sha256(policy_json.encode()).hexdigest()

                if full_hash in hash_to_id:
                    pid = hash_to_id[full_hash]
                    manifest[pid]["count"] += 1
                    if hostname not in manifest[pid]["used_by"]:
                        manifest[pid]["used_by"].append(hostname)
                else:
                    prefix = full_hash[:8]
                    if prefix in prefix_counts:
                        prefix_counts[prefix] += 1
                        pid = f"policy-{prefix}-{prefix_counts[prefix]}"
                    else:
                        prefix_counts[prefix] = 1
                        pid = f"policy-{prefix}"
                    hash_to_id[full_hash] = pid
                    manifest[pid] = {
                        "hash": full_hash,
                        "type": "cache_policy" if orig_key.startswith("cache_policy") else orig_key,
                        "count": 1,
                        "sample_hostname": hostname,
                        "used_by": [hostname],
                        "config": policy,
                    }

                # Replace inline policy with reference
                del beh[orig_key]
                beh[ref_key] = pid

    return manifest, all_irs


def _completeness_from_claims(all_irs):
    """Report-level CONVERSION completeness, from the LEDGER (`_claims`) AND the rule-level
    non_convertible report — NOT inferred from artifact counts. Returns "COMPLETE_EXACT" iff EVERY
    decision claim across all domains is EXACT AND no domain carries a rule-level non_convertible
    report entry; otherwise "PARTIAL_WITH_NC". FAIL CLOSED: only "EXACT" is a clean conversion —
    NON_CONVERTIBLE and LOSSY_WITH_WARNING are the expected not-clean statuses, and an ABSENT or
    UNEXPECTED claim status is an internal/ledger anomaly ALSO treated as not-clean (never silently
    COMPLETE_EXACT; the preprocess ledger validator is the primary status guard, this is
    defense-in-depth).

    A SEPARATE axis from the process STATUS (SCRIPT_STANDARDS): STATUS (OK/BLOCKED/PARTIAL/FATAL) is
    the EXECUTION-layer outcome (did the run complete, is it deployable), while completeness is the
    CONVERSION-fidelity outcome (did we convert everything exactly). They are ORTHOGONAL: a fully
    EXACT conversion can still be STATUS: BLOCKED (e.g. a KVS-size / quota gate), which is a
    COMPLETE_EXACT conversion that merely can't deploy as-is. So completeness deliberately does NOT
    fold in execution/deploy warnings (quota, KVS size): those live in STATUS + the warnings list.
    Folding them here would mislabel a clean conversion "PARTIAL_WITH_NC", implying non-convertible
    content that isn't present.

    BOTH channels are read because the finalize gate treats a per-leaf claim AND a rule-level
    non_convertible report entry as the two legitimate NC channels: some cache-rule NCs
    (status_code_ttl, complex-scope — see cdn-preprocess _mark_*_non_convertible) are recorded
    report-only with NO claim, so a claims-only scan would mislabel such a domain COMPLETE_EXACT
    while its own report lists NC items."""
    for ir in all_irs:
        for c in ir.get("_claims", []):
            if c.get("status") != "EXACT":   # fail closed: NC/LOSSY AND any unknown/absent status
                return "PARTIAL_WITH_NC"
        for beh in ir.get("cache_behaviors", []):
            if beh.get("non_convertible"):   # rule-level NC recorded report-only (no claim)
                return "PARTIAL_WITH_NC"
    return "COMPLETE_EXACT"


_LEDGER_VALID_STATUSES = frozenset({"EXACT", "LOSSY_WITH_WARNING", "NON_CONVERTIBLE"})


def finalize_ledger_gate(all_irs):
    """L2 finalize CONSISTENCY gate (Block 3b) — a LIGHT ledger/report check. Returns a reason string
    on the FIRST breach (→ FATAL: a converter bug, not a config problem), else None. It ABSORBS the
    ledger-contract checks the retired `_reconcile_ledger` used to guard (key shape / duplicate
    inventory / one-leaf-one-claim), reusing the shared `_bad_source_key` shape contract so the
    write-side API and this read-side gate can't drift. Six invariants, in reader-friendly order:
      1. every DecisionClaim status is a real outcome (EXACT / LOSSY_WITH_WARNING / NON_CONVERTIBLE);
      2. every inventory source key is a well-formed (kind, id, pointer) triple;
      3. every claim source key is a well-formed triple;
      4. no inventory leaf is inventoried twice (a duplicate would merge two units in the ledger);
      5. every inventory leaf has an OUTCOME (no silent drop) via one of TWO legitimate channels: a
         DecisionClaim, or a rule-level non_convertible REPORT entry (many cache-rule leaves are
         reported at the rule level without a per-leaf claim — the leaf-level laddering is optional
         future work, see docs/cleanup-inventory.md). A CLAIMED leaf must be claimed EXACTLY ONCE (one
         leaf, one fate); an UNCLAIMED leaf is legal ONLY if its unit is surfaced in the
         non_convertible report; unclaimed AND unreported = a silent drop. conversion_warnings do NOT
         count as coverage — only a claim or an NC report entry does;
      6. NC / LOSSY claims are SURFACED in the report (a non_convertible entry / a LOSSY reason),
         never recorded in the ledger ONLY (a user-invisible outcome).
    Does NOT touch ignored-feature or completeness semantics — those are separate report axes."""
    for ir in all_irs:
        host = ir.get("metadata", {}).get("hostname", "?")
        claims = ir.get("_claims", [])
        # (1) valid claim statuses
        for i, c in enumerate(claims):
            if c.get("status") not in _LEDGER_VALID_STATUSES:
                return (f"{host}: claim {i} has invalid ledger status {c.get('status')!r} "
                        f"(must be one of {sorted(_LEDGER_VALID_STATUSES)})")
        # (2) inventory source-key shape (shared contract)
        for k in ir.get("_inventory", []):
            bad = _bad_source_key(k)
            if bad:
                return f"{host}: malformed inventory source key — {bad}"
        # (3) claim source-key shape
        for i, c in enumerate(claims):
            for k in c.get("source_keys", []):
                bad = _bad_source_key(k)
                if bad:
                    return f"{host}: claim {i} has a malformed source key — {bad}"
        # (4) no duplicate inventory key (would silently merge two units' leaves)
        inv_seen = set()
        for k in ir.get("_inventory", []):
            tk = tuple(k)
            if tk in inv_seen:
                return f"{host}: duplicate inventory source key {list(tk)} (a leaf inventoried twice)"
            inv_seen.add(tk)
        # (5) NO SILENT DROP: every inventory leaf must have an outcome via a claim OR a rule-level
        #     non_convertible report entry (the two legitimate channels today — see the docstring).
        #     A CLAIMED leaf must be claimed exactly once (one leaf, one fate); an UNCLAIMED leaf is
        #     fine ONLY if its unit is reported NC; unclaimed AND unreported is a genuine silent drop.
        cover = {}
        for c in claims:
            for k in c.get("source_keys", []):
                tk = tuple(k)
                cover[tk] = cover.get(tk, 0) + 1
        doubles = sorted(k for k in inv_seen if cover.get(k, 0) > 1)
        if doubles:
            return (f"{host}: {len(doubles)} source-inventory leaf/leaves covered by MORE THAN ONE "
                    f"claim (one leaf, one fate): {[list(k) for k in doubles[:5]]}")
        # conversion_warnings deliberately NOT consulted — only a claim or an NC report entry covers a
        # leaf. reported_ids = the source ids surfaced in the non_convertible report.
        reported_ids = {e.get("cf_source_rule")
                        for b in ir.get("cache_behaviors", []) for e in b.get("non_convertible", [])}
        silent = sorted(k for k in inv_seen
                        if cover.get(k, 0) == 0 and k[1] not in reported_ids)
        if silent:
            return (f"{host}: {len(silent)} source-inventory leaf/leaves have NO outcome claim AND no "
                    f"non_convertible report entry (silently dropped): {[list(k) for k in silent[:5]]}")
        # (6) NC claims must reach the non_convertible report; LOSSY claims must carry a REASON so the
        #     ledger-derived Lossy section (report + summary lossy_items) can surface them (Option A).
        nc_claims = [c for c in claims if c.get("status") == "NON_CONVERTIBLE"]
        nc_report = [e for b in ir.get("cache_behaviors", []) for e in b.get("non_convertible", [])]
        if nc_claims and not nc_report:
            return (f"{host}: {len(nc_claims)} NON_CONVERTIBLE claim(s) in the ledger but the "
                    "non_convertible report is empty (a NC outcome hidden from the user)")
        for i, c in enumerate(claims):
            if c.get("status") == "LOSSY_WITH_WARNING" and not str(c.get("reason") or "").strip():
                return (f"{host}: LOSSY_WITH_WARNING claim {i} has no reason — a lossy outcome that "
                        "can't be surfaced meaningfully in the ledger-derived report (a ledger bug)")
    return None


def _aggregate_ignored_features(all_irs):
    """Aggregate the per-domain ignored-feature scans (Block 3) into ONE de-duplicated report. Each
    domain IR carries its zone's scan (identical across a zone's domains), so union + dedup by feature
    NAME across all domains — and, in a multi-zone run, across zones — collapses the repeats. A REPORT
    axis only: never touches STATUS or conversion completeness (an unread feature is not a claim).
    active_abandoned = the real "not covered by this conversion" signal (→ IGNORED_FEATURES count);
    files vs features are counted separately so a multi-file feature (Snippets) isn't double-counted."""
    keys = ("active_abandoned", "active_abandoned_files", "native_or_no_action",
            "handled_or_reported_by_waf_pipeline", "unknown_active")
    buckets = {k: set() for k in keys}
    for ir in all_irs:
        feat = ir.get("metadata", {}).get("ignored_features", {})
        for k in keys:
            buckets[k].update(feat.get(k, []))
    out = {k: sorted(v) for k, v in buckets.items()}
    out["active_abandoned_count"] = len(buckets["active_abandoned"])
    out["active_abandoned_files_count"] = len(buckets["active_abandoned_files"])
    return out


def _lossy_items_from_claims(all_irs):
    """The LOSSY_WITH_WARNING outcomes, read from the LEDGER (each domain's _claims) — the source of
    truth (Block 3b / Option A). Returns [{hostname, source_keys, reason}], one per LOSSY claim.
    SUPERSEDES the old conversion_warnings scan, which only saw the ONE path that called
    _mark_result_lossy (browser_ttl) and MISSED every viewer-op LOSSY (response-header / RHP-rehome),
    undercounting them. Counting CLAIMS also avoids double-counting browser_ttl (which has both a claim
    and a conversion_warning) — a LOSSY claim is exactly one item. conversion_warnings stays for
    NON-outcome notes (quota, min-TLS baseline, case-sensitive path) but is no longer the LOSSY source."""
    out = []
    for ir in all_irs:
        host = ir.get("metadata", {}).get("hostname", "?")
        for c in ir.get("_claims", []):
            if c.get("status") == "LOSSY_WITH_WARNING":
                out.append({"hostname": host,
                            "source_keys": [list(k) for k in c.get("source_keys", [])],
                            "reason": c.get("reason", "")})
    return out


def build_summary(all_irs, manifest, shadow_warnings, skipped_domains, csp_quota=None):
    """Build cdn_summary.json: the counts, warnings and lossy items that the last stage and
    generate-report.py show to the user.

    csp_quota: the EFFECTIVE account Content-Security-Policy length quota (default 1783 when
    None). The user can declare a raised quota (up to the 8192 hard ceiling) so a large CSP
    that the conversion already carries EXACT doesn't emit a spurious deploy-blocking warning.
    """
    # Detect S3 the SAME way the scaffold decides to generate an OAC: any
    # behavior whose origin is S3 (origin['s3_origin']). Keying on the
    # domain-level origin_type=='s3' alone would miss a Cloud-Connector→S3
    # origin (set per-behavior), leaving that OAC without the bucket-policy
    # guidance in the report.
    has_s3 = any(
        b.get("origin", {}).get("s3_origin")
        for ir in all_irs for b in ir.get("cache_behaviors", [])
    )

    all_warnings = list(shadow_warnings)
    if skipped_domains:
        for sd in skipped_domains:
            all_warnings.append(f"Domain skipped: {sd.get('hostname', '?')} — {sd.get('reason', '?')}")

    # Per-domain conversion warnings recorded in preprocess (e.g. case-insensitive
    # wildcard → case-sensitive CloudFront behavior).
    for ir in all_irs:
        for w in ir["metadata"].get("conversion_warnings", []):
            all_warnings.append(w)

    # KVS size estimation per domain
    for ir in all_irs:
        hostname = ir["metadata"]["hostname"]
        kvs_data = ir["metadata"].get("kvs_data", [])
        kvs_req = ir["metadata"].get("kvs_requirements", {})
        # Skip only when there is genuinely nothing to size: no kvs_data AND neither geo KVS table
        # is needed. A needs_eu-ONLY domain still seeds the eu: entries, so it must NOT be skipped —
        # the old guard checked needs_continent alone and under-counted the eu-only case.
        if not kvs_data and not kvs_req.get("needs_continent") and not kvs_req.get("needs_eu"):
            continue
        # Estimate: each entry = key bytes + value bytes + ~20 bytes overhead.
        # AWS measures the store size in BYTES (_nbytes encodes to UTF-8) — a char
        # count under-reports multi-byte content (IDN hosts, non-Latin paths),
        # which could let a real >5 MB store slip under the HARD-limit gate below.
        total_bytes = sum(_nbytes(e.get("key", "")) + _nbytes(e.get("value", "")) + 20
                          for e in kvs_data)
        # Continent/EU mappings add ~3KB
        if kvs_req.get("needs_continent"):
            total_bytes += 3000
        if kvs_req.get("needs_eu"):
            total_bytes += 300
        # The 5 MB per-store size is a HARD CloudFront limit — NOT adjustable via
        # Service Quotas or a Support case (verified: it has no increase path;
        # writes past 5 MB fail with EntitySizeLimitExceeded). So >5 MB is a
        # QUOTA-REDESIGN blocker (the data must be split across stores or shrunk),
        # NOT a "request a quota increase". The estimate is approximate, so a
        # 4–5 MB store is flagged as approaching (it may cross 5 MB once seeded).
        # Display FLOORS to 2 decimals (integer math, no round-up): a store BELOW
        # 5 MB never rounds UP to "5.00 MB" in the "approaching" tier the way a
        # plain :.2f would (4,996,000 B → "4.99 MB", not "5.00"). Exactly
        # 5,000,000 B does show "5.00 MB", but that's honest — it is exactly at
        # (not over) the 5 MB cap, which is why it's still in the approaching
        # tier (the blocker gate is > 5,000,000, and 5 MB itself is allowed).
        est_mb = (total_bytes // 10_000) / 100
        if total_bytes > 5_000_000:
            all_warnings.append(
                f"{QUOTA_REDESIGN} — KVS for {hostname}: estimated {est_mb:.2f} MB exceeds the "
                f"5 MB HARD per-store limit, NOT adjustable via Service Quotas/Support. "
                f"Deploy/seeding will be rejected (EntitySizeLimitExceeded). Split the data "
                f"across multiple key value stores (a domain's error pages, bulk redirects, "
                f"and IP/geo lists can each use a separate store) or shrink it before deploying."
            )
        elif total_bytes > 4_000_000:
            all_warnings.append(
                f"KVS for {hostname}: estimated {est_mb:.2f} MB (5 MB is a HARD, non-raisable "
                f"limit). Close to the cap — the estimate is approximate, so verify after "
                f"seeding; if it crosses 5 MB, split the data across multiple stores."
            )
        elif total_bytes > 3_000_000:
            all_warnings.append(
                f"KVS for {hostname}: estimated {est_mb:.2f} MB (HARD limit 5 MB). "
                f"Approaching limit — monitor after deployment."
            )

    # ── CloudFront quota checks (soft vs hard) ────────────────────────────────
    # SOFT quotas carry "Request a higher quota" in the AWS docs — the user can
    # raise them via Service Quotas. HARD quotas cannot be raised, so exceeding
    # one means the config must be redesigned before it can deploy. The messages
    # say which, so the user doesn't waste a Support request on an unraisable
    # limit. See _quota_warn.
    def _quota_warn(count, limit, hard, subject, limit_label="default quota"):
        """Append a soft/hard quota warning if count exceeds (or nears) limit.

        Each over-limit warning starts with a machine-readable tag so the final
        ---RESULT--- and the agent know what to DO, not just that a number was
        exceeded:
          QUOTA-REDESIGN — HARD limit, not adjustable. Deploy WILL be rejected
                           forever as-is; the source must be shrunk/redesigned.
          QUOTA-RAISE    — SOFT limit, adjustable. Config is correct; deploy is
                           blocked only until the quota is raised, then deploys
                           unchanged (the tool has already minimized usage via
                           dedup — there is no further code-side lever).
        `limit_label` names the
        limit in the message — "default quota" for the built-in defaults, or e.g.
        "declared quota" when the user supplied a custom value (round-14 finding
        3: never call a user-declared value the "default")."""
        if count > limit:
            if hard:
                all_warnings.append(
                    f"{QUOTA_REDESIGN} — {subject}: {count} exceeds the HARD limit of "
                    f"{limit}, NOT adjustable via Service Quotas/AWS Support. Deploy will "
                    f"be rejected as-is — reduce/redesign the source before deploying.")
            else:
                all_warnings.append(
                    f"{QUOTA_RAISE} — {subject}: {count} exceeds the {limit_label} of "
                    f"{limit} (SOFT). The conversion is correct; request an increase via "
                    f"Service Quotas, then deploy unchanged. Deploy is blocked until raised.")
        elif not hard and count > limit * 0.8:
            all_warnings.append(
                f"{subject}: {count} approaching the {limit_label} of {limit} (SOFT).")

    # Effective CSP length quota: default 1783, or a user-declared value (positive, ≤8192)
    # validated by the SHARED validate_csp_quota (round-14 finding 3 — REJECT zero/negative/
    # over-ceiling, never clamp). This is a DEPLOY-READINESS gate, NOT a conversion outcome:
    # a CSP the conversion carries EXACT still needs the account quota raised to deploy, so an
    # over-quota CSP is a QUOTA-RAISE (deploy blocked until raised), never a redesign. When the
    # user declares a value the message must call it the "declared quota", not "default".
    csp_quota_is_custom = csp_quota is not None
    eff_csp_quota = validate_csp_quota(csp_quota) if csp_quota_is_custom else CSP_DEFAULT_QUOTA

    # Per-account custom policy counts (SOFT: 20 each).
    policy_counts = {"cache_policy": 0, "origin_request_policy": 0, "response_headers_policy": 0}
    for entry in manifest.values():
        t = entry["type"]
        if t in policy_counts:
            policy_counts[t] += 1
    # Shared custom ORPs (native CloudFront-* header forwarding) are ALSO
    # aws_cloudfront_origin_request_policy resources and count against the same
    # 20/account quota. They're generated in cdn-generate-shared-policies (deduped
    # by header set), not in the manifest — count distinct header sets here so the
    # quota check (and the final ---RESULT--- warning) reflects the real total.
    # Was a bug: 54 hosts each got an identical custom ORP → hit the 20 cap.
    policy_counts["origin_request_policy"] += len(custom_orps(all_irs))
    for ptype, label in [
        ("cache_policy", "Custom cache policies per account"),
        ("origin_request_policy", "Custom origin request policies per account (incl. shared custom ORPs)"),
        ("response_headers_policy", "Custom response headers policies per account"),
    ]:
        _quota_warn(policy_counts[ptype], 20, False, label)

    # Per-policy item quotas. Counts (query/header/cookie ≤ 10) are SOFT; the
    # combined name length (≤ 1024) is HARD.
    for pid, entry in manifest.items():
        cfg = entry["config"]
        used = ", ".join(entry.get("used_by", [entry.get("sample_hostname", "?")]))
        if entry["type"] == "cache_policy":
            ck = cfg.get("cache_key", cfg)
            qs = ck.get("query_strings_list", ck.get("query_strings", []))
            hd = ck.get("headers", [])
            co = ck.get("cookies", [])
            qs = qs if isinstance(qs, list) else []
            _quota_warn(len(qs), 10, False, f"Cache policy {pid} (used by {used}) query strings")
            _quota_warn(len(hd) if isinstance(hd, list) else 0, 10, False, f"Cache policy {pid} (used by {used}) headers")
            _quota_warn(len(co) if isinstance(co, list) else 0, 10, False, f"Cache policy {pid} (used by {used}) cookies")
            _quota_warn(_combined_name_len(qs, hd, co), 1024, True,
                        f"Cache policy {pid} (used by {used}) combined query/header/cookie name length")
        elif entry["type"] == "origin_request_policy":
            fwd = cfg.get("forward", {})
            qs = fwd.get("query_strings_list", []) if isinstance(fwd.get("query_strings_list"), list) else []
            hd = cfg.get("headers", []) if isinstance(cfg.get("headers"), list) else []
            co = fwd.get("cookies_list", []) if isinstance(fwd.get("cookies_list"), list) else []
            _quota_warn(_combined_name_len(qs, hd, co), 1024, True,
                        f"Origin request policy {pid} (used by {used}) combined name length")
        elif entry["type"] == "response_headers_policy":
            ch = cfg.get("custom_headers", [])
            _quota_warn(len(ch) if isinstance(ch, list) else 0, 10, False,
                        f"Response headers policy {pid} (used by {used}) custom headers")
            # CSP length vs the EFFECTIVE account quota (default 1783, raisable to 8192). The
            # conversion is EXACT regardless; over the effective quota → QUOTA-RAISE (deploy
            # blocked until the account quota is raised, then deploys unchanged). This is a
            # soft, raisable limit — raised via Service Quotas (L-E9944CCE).
            csp_entry = (cfg.get("security_headers") or {}).get("Content-Security-Policy")
            csp_val = ((csp_entry or {}).get("normalized") or {}).get("value") if csp_entry else None
            if isinstance(csp_val, str):
                _quota_warn(len(csp_val), eff_csp_quota, False,
                            f"Response headers policy {pid} (used by {used}) "
                            f"Content-Security-Policy length",
                            limit_label=("declared quota" if csp_quota_is_custom
                                         else "default quota"))

    # Per-distribution quotas (all keyed on the domain's own IR).
    for ir in all_irs:
        hostname = ir["metadata"]["hostname"]
        # Cache behaviors per distribution (SOFT: 75).
        _quota_warn(len(ir["cache_behaviors"]), 75, False, f"{hostname}: cache behaviors")

        # Custom ORP header whitelist (SOFT: 10). The shared custom ORP forwards
        # the UNION of required_orp_headers across all of the domain's behaviors
        # (orp_header_union — the SAME helper the resource and reference use).
        # Checking per-behavior would miss a domain that stays <10 on each
        # behavior but exceeds 10 in the union — the real ORP resource is what
        # AWS validates. Header NAME length also counts toward the 1024
        # combined-name HARD limit.
        orp_union = orp_header_union(ir)
        if orp_union:
            _quota_warn(len(orp_union), 10, False,
                        f"{hostname}: custom ORP forwarded headers (union across behaviors)")
            _quota_warn(sum(len(h) for h in orp_union), 1024, True,
                        f"{hostname}: custom ORP combined header-name length")

        # Origins per distribution (SOFT: 100). Origins are deduped by domain in
        # collect_origins, so count distinct origin domains across behaviors —
        # this matches the number of origin blocks the scaffold emits.
        origin_domains = {b.get("origin", {}).get("domain")
                          for b in ir["cache_behaviors"]
                          if b.get("origin", {}).get("domain")}
        _quota_warn(len(origin_domains), 100, False, f"{hostname}: origins per distribution")

    # Per-account totals the pipeline can know here: one distribution per proxied
    # host (SOFT: 500). NOTE: the KVS-store quota is NOT checked here — KVS is
    # content-hash DEDUPED in Stage 8 (cdn-generate-js), so the real store count
    # (shared groups + standalone) is only known there, and that's where the 200
    # SOFT quota is checked. Counting per-host here (one KVS per host needing it)
    # would grossly over-report (e.g. 54 hosts → 2 actual stores) — a false alarm.
    _quota_warn(len(all_irs), 500, False, "Distributions per account (one per proxied host)")

    # CFF count quota (default 100) is checked post-dedup in Stage 8 (generate-js),
    # which reports the actual deduped CFF_TOTAL. It is raised via
    # Service Quotas. The CFF SIZE limit (10 KB) is HARD and
    # enforced there too.

    # CORS credentials + wildcard check
    for pid, entry in manifest.items():
        if entry["type"] != "response_headers_policy":
            continue
        cors = entry["config"].get("cors")
        if not cors or not isinstance(cors, dict):
            continue
        if cors.get("Access-Control-Allow-Credentials") == "true":
            origins = cors.get("Access-Control-Allow-Origin", "")
            headers = cors.get("Access-Control-Allow-Headers", "")
            used = ", ".join(entry.get("used_by", [entry.get("sample_hostname", "?")]))
            if "*" in origins:
                all_warnings.append(
                    f"CORS policy {pid} (used by {used}): credentials=true with wildcard "
                    f"origin. Converted using TLD wildcard patterns (*.com, *.net, etc.) "
                    f"which cover ~60 common TLDs. CloudFront echoes back the exact "
                    f"request Origin value. Limitations: (1) Origins on unlisted TLDs "
                    f"will not match — add patterns to policies.tf as needed. "
                    f"(2) Origins with non-standard ports are not matched by scheme-less "
                    f"wildcards. CloudFront only serves on ports 80/443, so this only "
                    f"affects cross-origin requests FROM non-standard-port origins."
                )
            if "*" in origins and not cors.get("_origin_override", True):
                all_warnings.append(
                    f"CORS policy {pid} (used by {used}): Cloudflare operation was 'add' "
                    f"(not 'set'). CloudFront cors_config with origin_override=false will "
                    f"not add CORS headers when the request has no Origin header. This "
                    f"differs from Cloudflare which adds headers unconditionally. Only "
                    f"affects non-browser clients (curl, SDKs) — browsers always send "
                    f"Origin for cross-origin requests."
                )
            if "*" in headers:
                all_warnings.append(
                    f"CORS policy {pid} (used by {used}): credentials=true with wildcard "
                    f"headers. Replaced with common header set (Authorization, Content-Type, "
                    f"Origin, Accept, X-Requested-With). Add additional headers in policies.tf "
                    f"if your application requires them."
                )

    # Op-less behaviors that STILL carry the CFF because the domain has a
    # zone-wide op (no path condition) — those must run on every behavior to
    # match Cloudflare's zone scope, so the tool keeps them. (Op-less behaviors
    # in a domain with NO zone-wide op are dropped automatically by the scaffold
    # — inv: _behavior_needs_cff — and are NOT flagged.) This is a cost note, not
    # an action item; the drop is already automatic where it's safe.
    cff_no_ops = []
    for ir in all_irs:
        hostname = ir["metadata"]["hostname"]
        has_zonewide = any(op.get("scope_pattern", "*") == "*"
                           for b in ir["cache_behaviors"]
                           for op in b.get("viewer_request_ops", []) + b.get("viewer_response_ops", []))
        if not has_zonewide:
            continue
        no_ops_behs = [b["path_pattern"] for b in ir["cache_behaviors"]
                       if not b.get("viewer_request_ops") and not b.get("viewer_response_ops")
                       and b["path_pattern"] not in ("default", "*")]
        if no_ops_behs:
            cff_no_ops.append((hostname, no_ops_behs))
    if cff_no_ops:
        # Show sample paths from first domain
        sample = cff_no_ops[0][1]
        paths = ", ".join(f"`{p}`" for p in sample[:5])
        if len(sample) > 5:
            paths += f" (+{len(sample) - 5} more)"
        all_warnings.append(
            f"CFF zone-wide association ({len(cff_no_ops)} domains): these domains have a "
            f"zone-wide rule (no path condition — bulk redirects / header transforms), so the "
            f"shared CFF is attached to every behavior, including path behaviors with no rule of "
            f"their own (e.g. {paths}). This is required to replicate Cloudflare's zone-wide scope "
            f"and adds CFF invocation cost ($0.10/million requests) on those paths. Behaviors NOT "
            f"covered by a zone-wide rule already carry no CFF. To trim further, delete a "
            f"behavior's function_associations block in main.tf — but the zone-wide redirects / "
            f"header mutations will then no longer apply to that path."
        )

    # Summary facts for the pipeline's final ---RESULT--- (the last step,
    # cdn-validate-js, reads cdn_summary.json and surfaces these to the user, so
    # deploy concerns aren't buried in the report / diluted by later steps).
    total_nc = sum(len(b.get("non_convertible", []))
                   for ir in all_irs for b in ir.get("cache_behaviors", []))
    # LOSSY_WITH_WARNING: converted-and-deployed but with a KNOWN behavioral gap the user must accept
    # (e.g. a header a viewer CFF won't apply to error responses). Read from the LEDGER (_claims) — the
    # source of truth (Block 3b / Option A), NOT from conversion_warnings, which only carried the
    # browser_ttl path and undercounted every viewer-op LOSSY. Counting claims also avoids
    # double-counting browser_ttl (claim + warning). Only EXACT conversions are clean.
    lossy_details = _lossy_items_from_claims(all_irs)
    summary = {
        "domains": len(all_irs),
        "total_policies": len(manifest),
        "non_convertible_items": total_nc,
        "lossy_items": len(lossy_details),        # known-gap conversions (from the LEDGER, not clean)
        "lossy_details": lossy_details,           # per-LOSSY {hostname, source_keys, reason} for the report
        # CONVERSION completeness (from the ledger, separate from STATUS): COMPLETE_EXACT iff every
        # claim is EXACT; any NON_CONVERTIBLE/LOSSY_WITH_WARNING → PARTIAL_WITH_NC. Does NOT flip the
        # process STATUS (an expected NC is not an execution failure) — see _completeness_from_claims.
        "completeness": _completeness_from_claims(all_irs),
        # IGNORED FEATURES (Block 3): active Cloudflare features the CDN pipeline does not read (a
        # SEPARATE report axis — NOT in STATUS, NOT in completeness). active_abandoned = real gaps;
        # native/waf/unknown buckets kept for the full breakdown. See _aggregate_ignored_features.
        "ignored_features": _aggregate_ignored_features(all_irs),
        # Enabled rules whose hosts are not among the converted domains (zone-level, same in every IR).
        "rules_without_domain": all_irs[0]["metadata"].get("rules_without_domain", []) if all_irs else [],
        "warnings": all_warnings,               # quota + shadow + limit + lossy warnings
        "s3_oac_bucket_policy_required": has_s3,  # every S3 origin needs a manual bucket policy
        "skipped_domains": [sd.get("hostname", "?") for sd in skipped_domains],
        "skipped_details": skipped_domains,
    }
    return summary


_USAGE = ("Usage: cdn-finalize.py <output_dir> [skipped_domains_json] "
          "[--csp-quota N]")


def _arg_error(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    print(_USAGE, file=sys.stderr)
    sys.exit(1)


def main():
    # Optional --csp-quota N: the account's EFFECTIVE Content-Security-Policy length quota
    # (default 1783, raisable to 8192). Declaring a raised quota suppresses the QUOTA-RAISE
    # warning for a large CSP the conversion already carries EXACT. Parsed out first so it
    # doesn't shift the positional args; ALL arg validation (finding 4) happens here so a bad
    # invocation gives a usage error, never a traceback.
    argv = list(sys.argv[1:])
    csp_quota = None
    while "--csp-quota" in argv:
        i = argv.index("--csp-quota")
        if i + 1 >= len(argv):
            _arg_error("--csp-quota requires a value")
        if csp_quota is not None:
            _arg_error("--csp-quota given more than once")
        try:
            # SHARED validator (finding 3): reject zero/negative/over-8192, never clamp — so
            # the CLI and build_summary() agree and the report can't misstate the quota.
            csp_quota = validate_csp_quota(argv[i + 1])
        except ValueError as e:
            _arg_error(f"--csp-quota: {e}")
        del argv[i:i + 2]

    # Re-validate the POSITIONAL args AFTER stripping options (finding 4): removing an option
    # can leave zero positionals (`--csp-quota N` alone → argv[0] IndexError), and an unknown
    # flag or a third positional is a mistake, not a silently-ignored arg.
    unknown = [a for a in argv if a.startswith("--")]
    if unknown:
        _arg_error(f"unknown option(s): {' '.join(unknown)}")
    if len(argv) < 1:
        _arg_error("missing required <output_dir>")
    if len(argv) > 2:
        _arg_error(f"unexpected extra argument(s): {' '.join(argv[2:])}")

    output_dir = os.path.expanduser(argv[0])
    skipped_domains = []
    if len(argv) >= 2 and os.path.exists(argv[1]):
        with open(argv[1]) as f:
            skipped_domains = json.load(f)

    acc_dir = os.path.join(output_dir, "ir", "accumulator")
    val_dir = os.path.join(output_dir, "ir", "validation", "chunk")
    final_dir = os.path.join(output_dir, "ir", "final")
    shutil.rmtree(final_dir, ignore_errors=True)  # a domain of an earlier run may have failed now
    os.makedirs(final_dir)

    # Step 1: Verify all accumulators have V1 PASS
    json_files = sorted(f for f in os.listdir(acc_dir) if f.endswith(".json") and not f.endswith(".error.json"))
    for filename in json_files:
        hostname = filename.replace(".json", "")
        v1_path = os.path.join(val_dir, f"{hostname}-v1.json")
        if not os.path.exists(v1_path):
            print(f"ERROR: V1 validation report not found for {hostname}", file=sys.stderr)
            sys.exit(1)
        with open(v1_path) as f:
            v1 = json.load(f)
        if v1.get("status") != "PASS":
            print(f"ERROR: {hostname} did not pass V1 validation", file=sys.stderr)
            sys.exit(1)

    # Step 2: Load all IRs
    all_irs = []
    for filename in json_files:
        with open(os.path.join(acc_dir, filename)) as f:
            all_irs.append(json.load(f))

    # Step 3: Sort cache behaviors and detect shadows
    all_shadow_warnings = []
    for ir in all_irs:
        ir["cache_behaviors"] = sort_behaviors(ir["cache_behaviors"])
        warnings = detect_shadows(ir["cache_behaviors"])
        all_shadow_warnings.extend(
            f"{ir['metadata']['hostname']}: {w}" for w in warnings
        )

    # Step 4: Policy deduplication
    add_switched_off_policies(all_irs)
    manifest, all_irs = dedup_policies(all_irs)

    # Step 5: Write finalized IR files
    for ir in all_irs:
        hostname = ir["metadata"]["hostname"]
        ir["metadata"]["finalized_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        out_path = os.path.join(final_dir, f"{hostname}.json")
        with open(out_path, "w") as f:
            json.dump(ir, f, indent=2, ensure_ascii=False)
        print(f"OK: {hostname} → {len(ir['cache_behaviors'])} behaviors")

    # Step 6: Write dedup manifest
    manifest_out = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_policies": len(manifest),
        "policies": dict(sorted(manifest.items())),
    }
    manifest_path = os.path.join(output_dir, "ir", "dedup_manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest_out, f, indent=2, ensure_ascii=False)
    print(f"OK: dedup_manifest.json → {len(manifest)} unique policies")

    # L2 finalize consistency gate (Block 3b): halt LOUD on a ledger/report integrity breach — a
    # converter bug, not a config problem. FATAL (exit 2) here, BEFORE the summary is written, so a
    # corrupt ledger never ships a misleading cdn_summary.
    _gate_breach = finalize_ledger_gate(all_irs)
    if _gate_breach:
        emit_result("FATAL", exit_after=True, ACTION="FIX",
                    CONTEXT=f"L2 ledger/report consistency breach — {_gate_breach}. This is a converter "
                            "bug (not a config problem); the run is halted before the summary is written.")

    # Step 7: Write machine-readable deploy summary
    summary = build_summary(all_irs, manifest, all_shadow_warnings, skipped_domains,
                            csp_quota=csp_quota)
    # cdn-generate-js (Stage 8) augments this with post-dedup CFF/KVS counts;
    # cdn-validate-js (last step) reads it for the final summary ---RESULT---.
    summary_path = os.path.join(output_dir, "ir", "cdn_summary.json")
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    print(f"OK: cdn_summary.json written")

    # Summary
    shared_count = sum(1 for v in manifest.values() if v["count"] > 1)
    print(f"\n{'='*60}")
    print(f"Finalized {len(all_irs)} domains, {len(manifest)} unique policies ({shared_count} shared)")
    if all_shadow_warnings:
        print(f"⚠ {len(all_shadow_warnings)} shadowed rule warnings")
    if skipped_domains:
        print(f"⚠ {len(skipped_domains)} domains skipped")


if __name__ == "__main__":
    main()

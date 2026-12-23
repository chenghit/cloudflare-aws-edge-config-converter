"""Shared constants and utilities for WAF analysis scripts."""
import glob
import json
import os
import sys

from waf_statements import FINGERPRINT_FIELDS, check_leaf
from waf_expr_parser import serialize


# ── Backup-file loading ──────────────────────────────────────────────────────

def fatal(context):
    """Emit the standard ---RESULT--- FATAL block (SCRIPT_STANDARDS) and exit."""
    print(f"ERROR: {context}", file=sys.stderr)
    print("\n---RESULT---\nSPEC: 1\nSTATUS: FATAL\nACTION: FIX\n"
          f"CONTEXT: {context}")
    sys.exit(1)


def load_backup_json(path, what):
    """Load a Cloudflare backup file that IS present on disk.

    Absent files are the CALLER's concern (a feature simply wasn't backed up →
    treat as 0 rules — that's fine). But a file that IS present must be a
    well-formed, successful Cloudflare API response (`{"success": true,
    "result": ...}`). Silently treating a present-but-corrupt file as empty is
    the bug this guards: it would drop real rules and let the converter emit an
    EMPTY WAF while reporting success. A present-but-malformed file is FATAL."""
    try:
        with open(path) as f:
            data = json.load(f)
    except (json.JSONDecodeError, ValueError) as e:
        fatal(f"{what} is present but not valid JSON ({path}): {e}")
    if not isinstance(data, dict) or data.get("success") is not True or "result" not in data:
        got = data.get("success") if isinstance(data, dict) else f"<{type(data).__name__}>"
        fatal(f"{what} is present but not a successful Cloudflare API response "
              f"(success={got!r}, result key {'present' if isinstance(data, dict) and 'result' in data else 'MISSING'}) "
              f"({path}) — re-run the backup; do not convert a corrupt export")
    return data


def backup_rules(data, path, what):
    """Extract and validate the rules array from a custom/rate backup (call on the dict returned
    by load_backup_json). `result` may be a bare list of rule objects, or an object with a
    list-typed `rules`; every rule must be an object. FATAL on any other shape — a valid envelope
    with a wrong-shaped result (e.g. `{"result": {}}`) would otherwise be read as 0 rules and ship
    an EMPTY WAF as success, and a bare `{"result": []}` would crash `.get("rules")` on a list."""
    result = data["result"]
    if isinstance(result, list):
        rules = result
    elif isinstance(result, dict) and isinstance(result.get("rules"), list):
        rules = result["rules"]
    else:
        rules_type = type(result.get("rules")).__name__ if isinstance(result, dict) else "n/a"
        fatal(f"{what}: result is neither a rules list nor a {{\"rules\": [...]}} object "
              f"(result={type(result).__name__}, rules={rules_type}) ({path})")
    if not all(isinstance(r, dict) for r in rules):
        fatal(f"{what}: a rule entry is not an object ({path})")
    return rules


def backup_list(data, path, what):
    """Validate that `result` is a list of objects — the shape of IP-Lists / List-Items /
    IP-Access exports (call on the dict returned by load_backup_json). FATAL otherwise, for the
    same reason as backup_rules: a wrong shape silently read as empty drops real rules/items."""
    result = data["result"]
    if not isinstance(result, list):
        fatal(f"{what}: result is not a list (got {type(result).__name__}) ({path})")
    if not all(isinstance(x, dict) for x in result):
        fatal(f"{what}: a result entry is not an object ({path})")
    return result


# ── Non-convertible fields ───────────────────────────────────────────────────

NON_CONVERTIBLE_FIELDS = {
    # Bot detection
    "cf.verified_bot_category", "cf.bot_management.score",
    "cf.bot_management.js_detection.passed",
    "cf.bot_management.detection_ids", "cf.bot_management.verified_bot",
    # Attack scores
    "cf.waf.score", "cf.waf.score.sqli", "cf.waf.score.xss", "cf.waf.score.rce",
    # Fraud prevention
    "cf.waf.credential_check.password_leaked",
    "cf.waf.credential_check.username_leaked",
    "cf.waf.credential_check.similar_password_leaked",
    "cf.waf.credential_check.user_and_password_leaked",
    "cf.waf.credential_check.authentication_detected",
    "cf.waf.credential_check.disposable_email",
    # Connection / protocol
    "ssl", "http.request.version",
    # Geography (no AWS equivalent)
    "ip.src.continent",
    # Client cert
    "cf.tls_client_auth.cert_verified",
}

# AWS equivalents for non_convertible_notes
NON_CONVERTIBLE_AWS_EQUIV = {
    "cf.verified_bot_category": "AWS WAF Bot Control managed rule group",
    "cf.bot_management.score": "AWS WAF Bot Control managed rule group",
    "cf.waf.score": "AWS WAF Common Rule Set (already included)",
    "cf.waf.score.sqli": "AWS WAF SQLi Rule Set (already included)",
    "cf.waf.score.xss": "AWS WAF Common Rule Set (already included)",
    "cf.waf.credential_check.password_leaked": "AWS WAF Fraud Control ATP",
    "cf.waf.credential_check.username_leaked": "AWS WAF Fraud Control ATP",
    "ssl": "CloudFront viewer protocol policy",
    "http.request.version": "CloudFront Function",
    "ip.src.continent": "CloudFront Function with country-to-continent mapping",
    # Cloudflare MANAGED IP Lists (referenced as a VALUE like `ip.src in $cf.xxx`,
    # not a field). The full set per Cloudflare's Managed Lists doc — all 5 are IP
    # lists; there are no managed hostname/ASN lists. AWS has no importable
    # equivalent, so the closest AWS managed rule group is noted per list. Any
    # `$cf.*` value is still caught by is_managed_list_value() regardless of this
    # table, so an unlisted future name is treated as non-convertible too (it just
    # gets the generic "No direct equivalent" note).
    "$cf.open_proxies": "AWS WAF Amazon IP reputation list / Anonymous IP list managed rule group",
    "$cf.anonymizer": "AWS WAF Anonymous IP list managed rule group",
    "$cf.vpn": "AWS WAF Anonymous IP list managed rule group",
    "$cf.malware": "AWS WAF Amazon IP reputation list managed rule group",
    "$cf.botnetcc": "AWS WAF Amazon IP reputation list managed rule group",
}


def is_managed_list_value(value):
    """A Cloudflare MANAGED list, referenced as a VALUE (e.g. `ip.src in
    $cf.open_proxies`). These are Cloudflare-curated lists with no importable
    AWS equivalent — a rule using one is non-convertible (the closest AWS
    substitute is a managed rule group, surfaced via NON_CONVERTIBLE_AWS_EQUIV).
    Custom lists (`$block_list_1`) are convertible and are NOT matched here."""
    return isinstance(value, dict) and str(value.get("list", "")).startswith("cf.")


def iter_leaves(cond):
    """Every leaf condition of a tree."""
    if cond.get("op") == "not":
        yield from iter_leaves(cond["item"])
    elif "op" in cond:
        for item in cond["items"]:
            yield from iter_leaves(item)
    else:
        yield cond


def _extract_fields(cond):
    """All field names in a tree. A managed-list VALUE (`ip.src in
    $cf.open_proxies`) makes its leaf non-convertible even though the field is
    fine, so it is reported as the pseudo-field `$cf.open_proxies`."""
    fields = set()
    for leaf in iter_leaves(cond):
        if leaf.get("field"):
            fields.add(leaf["field"])
        if is_managed_list_value(leaf.get("value")):
            fields.add("$" + leaf["value"]["list"])
    return fields


def is_non_convertible(field):
    """A field (or `$cf.*` managed-list pseudo-field) AWS WAF has no equivalent
    for. Terms like this are pruned from the rule. A term this converter merely
    does not support is different: see unsupported_terms()."""
    if field in FINGERPRINT_FIELDS:
        return False
    return field in NON_CONVERTIBLE_FIELDS or field.startswith(("cf.", "$cf."))


def unsupported_terms(cond, url_normalization):
    """([(term, reason)], [note]) for a rule's condition tree.

    A term listed here makes the WHOLE rule non-convertible. Removing it would
    change the rule's range without need, since AWS can often express it by hand.
    Terms AWS cannot express at all are left out: they are pruned."""
    reasons, notes = {}, []
    for leaf in iter_leaves(cond):
        if any(is_non_convertible(f) for f in _extract_fields(leaf)):
            continue
        reason, leaf_notes = check_leaf(leaf, url_normalization)
        if reason:
            reasons[serialize(leaf)] = reason
        notes += [f"{serialize(leaf)}: {n}" for n in leaf_notes]
    return list(reasons.items()), list(dict.fromkeys(notes))


def _prune_non_convertible(cond):
    """Prune non-convertible branches. Returns (pruned_tree_or_None, removed_fields)."""
    removed = set()

    if "op" in cond:
        op = cond["op"]
        if op == "or":
            kept = []
            for item in cond["items"]:
                pruned, rm = _prune_non_convertible(item)
                removed |= rm
                if pruned is not None:
                    kept.append(pruned)
            if not kept:
                return None, removed
            return (kept[0] if len(kept) == 1 else {"op": "or", "items": kept}), removed

        if op == "and":
            all_items_ok = True
            for item in cond["items"]:
                fields = _extract_fields(item)
                if any(is_non_convertible(f) for f in fields):
                    all_items_ok = False
                    removed |= {f for f in fields if is_non_convertible(f)}
            if not all_items_ok:
                kept = []
                for item in cond["items"]:
                    fields = _extract_fields(item)
                    if not any(is_non_convertible(f) for f in fields):
                        kept.append(item)
                if not kept:
                    return None, removed
                return (kept[0] if len(kept) == 1 else {"op": "and", "items": kept}), removed
            return cond, removed

        if op == "not":
            pruned, rm = _prune_non_convertible(cond["item"])
            removed |= rm
            if pruned is None:
                return None, removed
            return {"op": "not", "item": pruned}, removed

    field = cond.get("field", "")
    if is_non_convertible(field):
        return None, {field}
    # Leaf whose VALUE is a managed list (`ip.src in $cf.open_proxies`) — prune it
    # and report the list token (not the field, which is convertible on its own).
    if is_managed_list_value(cond.get("value")):
        return None, {"$" + cond["value"]["list"]}
    return cond, set()


def load_url_normalization(path):
    """(zone type or None when off, note) from URL-Normalization.txt."""
    if not path:
        return "rfc3986", ("URL-Normalization.txt is not in the backup; the Cloudflare default "
                           "(rfc3986, incoming URLs) was assumed for path conditions")
    result = load_backup_json(path, "URL normalization")["result"]
    if not isinstance(result, dict):
        fatal(f"URL normalization: result is not an object ({path})")
    if result.get("scope") == "none":
        return None, None
    kind = result.get("type")
    if kind not in ("rfc3986", "cloudflare"):
        fatal(f"URL normalization: unknown type {kind!r} ({path})")
    return kind, None


def reject_unsupported(entry, unsupported, notes_out):
    """Mark a rule non-convertible because of unsupported terms, and report them."""
    entry["convertibility"] = "no"
    entry["non_convertible_reason"] = "; ".join(f"{t}: {why}" for t, why in unsupported)
    for term, why in unsupported:
        notes_out.append({
            "rule": entry["name"], "rule_id": entry["id"], "field": term,
            "reason": f"{why}. The whole rule was left out",
            "aws_equivalent": "Manual conversion required",
            "manual_action": "Recreate this rule manually in AWS WAF",
        })


def classify_convertibility(cond):
    """Determine convertibility of a conditions tree.
    Returns (convertibility, pruned_tree_or_None, non_convertible_fields)."""
    all_fields = _extract_fields(cond)
    non_conv = {f for f in all_fields if is_non_convertible(f)}

    if not non_conv:
        return "yes", cond, []
    if non_conv == all_fields:
        return "no", None, sorted(non_conv)

    pruned, _ = _prune_non_convertible(cond)
    return "partial", pruned, sorted(non_conv)


def backup_source(config_path):
    """Return {"zone", "backup_time"} of the newest zone backup, for the report."""
    dirs = [d for d in glob.glob(os.path.join(config_path, "*", "*", ""))
            if os.path.basename(os.path.dirname(os.path.dirname(d))) != "account"]
    if not dirs:
        return None
    zone_dir = os.path.dirname(max(dirs, key=lambda d: d.rstrip(os.sep)))
    return {"zone": os.path.basename(os.path.dirname(zone_dir)),
            "backup_time": os.path.basename(zone_dir)}

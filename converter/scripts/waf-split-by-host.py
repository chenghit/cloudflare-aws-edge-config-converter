#!/usr/bin/env python3
"""waf-split-by-host.py — Split WAF IR by domain based on host conditions.

Reads waf_ir.json + DNS.txt, produces waf_ir_split.json with per-domain rule lists.
Host conditions are evaluated against the domain: a rule that cannot match it is
left out, a condition that always holds is removed, anything undecided stays.
Scope-down is re-derived per domain based on which skip rules are present.

Usage:
    python3 waf-split-by-host.py <config_path> <output_dir>
"""
import copy, glob, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from waf_common import iter_leaves
from waf_statements import MATCH_ALL, glob_to_regex


def find_file(config_path, pattern):
    """Newest timestamp of a per-zone file; fatal if it spans multiple zones."""
    matches = glob.glob(os.path.join(config_path, "**", pattern), recursive=True)
    if not matches:
        return None
    sources = {os.path.dirname(os.path.dirname(m)) for m in matches}
    if len(sources) > 1:
        zones = sorted(os.path.basename(s) for s in sources)
        print(f"ERROR: {pattern} found under multiple zones: {zones}", file=sys.stderr)
        print("\n---RESULT---\nSPEC: 1\nSTATUS: FATAL\nACTION: FIX\n"
              f"CONTEXT: multiple zones detected ({', '.join(zones)}); convert one zone at a time")
        sys.exit(1)
    chosen = sorted(matches)[-1]
    if len(matches) > 1:
        print(f"WARNING: {len(matches)} backups of {pattern} found; using newest "
              f"({os.path.basename(os.path.dirname(chosen))})", file=sys.stderr)
    return chosen


def extract_proxied_domains(config_path):
    """Read DNS.txt, return sorted list of proxied hostnames."""
    dns_path = find_file(config_path, "DNS.txt")
    if not dns_path:
        print("ERROR: DNS.txt not found", file=sys.stderr)
        sys.exit(2)
    try:
        with open(dns_path) as f:
            data = json.load(f)
    except (json.JSONDecodeError, ValueError):
        print(f"ERROR: DNS.txt is empty or invalid JSON: {dns_path}", file=sys.stderr)
        sys.exit(2)
    records = data.get("result", [])
    if isinstance(data.get("result"), dict):
        records = data["result"].get("records", [])
    return sorted(set(
        r["name"] for r in records
        if r.get("proxied") and r.get("type") in ("A", "AAAA", "CNAME")
    ))


# ── Host evaluation ──────────────────────────────────────────────────────────

def eval_host_leaf(leaf, domain, hostname_lists):
    """True / False when the leaf has one answer for every request to `domain`,
    None when it must stay in the rule (not a host condition, a wildcard DNS
    name, an unresolved list, or an operator that cannot be evaluated here)."""
    if leaf.get("field") in ("true", "false"):
        return leaf["field"] == "true"
    if leaf.get("field") != "http.host" or domain.startswith("*"):
        return None
    functions = leaf.get("functions", [])
    if functions not in ([], ["lower"]):
        return None
    op, value = leaf["operator"], leaf["value"]
    if op == "in" and isinstance(value, dict):
        hosts = value["set"] if "set" in value else hostname_lists.get(value["list"])
        if hosts is None:
            return None
        # Only a list has wildcard items; in an inline set `*` is a literal character
        return domain in hosts or ("list" in value and any(
            h.startswith("*.") and domain.endswith(h[1:]) for h in hosts))
    if not isinstance(value, str):
        return None
    if op in ("eq", "ne"):
        return (domain == value) == (op == "eq")
    if op == "contains":
        return value in domain
    if op == "starts_with":
        return domain.startswith(value)
    if op == "ends_with":
        return domain.endswith(value)
    if op in ("wildcard", "strict_wildcard"):
        return bool(re.search(glob_to_regex(value, op == "wildcard"), domain))
    return None


def fold_for_domain(cond, domain, hostname_lists):
    """Evaluate the host conditions of a tree for one domain. Returns True, False
    or the condition tree that is left to evaluate per request."""
    op = cond.get("op")
    if op == "not":
        inner = fold_for_domain(cond["item"], domain, hostname_lists)
        return (not inner) if isinstance(inner, bool) else {"op": "not", "item": inner}
    if op in ("and", "or"):
        absorbing = op == "or"  # True decides an OR, False decides an AND
        kept = []
        for item in cond["items"]:
            r = fold_for_domain(item, domain, hostname_lists)
            if r is absorbing:
                return absorbing
            if not isinstance(r, bool):
                kept.append(r)
        if not kept:
            return not absorbing
        return kept[0] if len(kept) == 1 else {"op": op, "items": kept}
    r = eval_host_leaf(cond, domain, hostname_lists)
    return cond if r is None else r


# ── Rule assignment ──────────────────────────────────────────────────────────

def _rule_tree(rule):
    """The tree the generator would emit (see waf-generate-cfn.rule_conditions)."""
    return rule.get("convertible_conditions" if rule.get("convertibility") == "partial"
                    else "conditions")


def rules_for_domain(all_rules, domain, hostname_lists):
    """Rules that can match requests to this domain, host conditions evaluated."""
    result = []
    for rule in all_rules:
        if rule.get("convertibility") == "no":
            continue
        tree = _rule_tree(rule)
        folded = True if tree is None else fold_for_domain(tree, domain, hostname_lists)
        if folded is False:
            continue
        new_rule = copy.deepcopy(rule)
        if folded is True:
            # A rate rule without a condition counts every request; a custom rule
            # needs an explicit match-all statement.
            folded = None if "aws_limit" in rule else MATCH_ALL
        new_rule["conditions"] = folded
        if "convertible_conditions" in new_rule:
            new_rule["convertible_conditions"] = folded
        names = {n for leaf in iter_leaves(folded or MATCH_ALL)
                 for n in leaf.get("_ip_set_names", [])}
        new_rule["ip_sets"] = [s for s in rule.get("ip_sets", []) if s["name"] in names]
        result.append(copy.deepcopy(new_rule))
    return result


def _rederive_scope_down(rules):
    """Re-derive scope_down for each rule based on which skip rules are present."""
    skip_all_remaining_seen = False
    skip_ratelimit_seen = False
    for rule in rules:
        action = rule.get("action", "")
        if action == "skip":
            rule["scope_down"] = {"skip_all_remaining_custom_rules": False}
            labels = rule.get("labels", [])
            if "skip:all_remaining_custom_rules" in labels:
                skip_all_remaining_seen = True
            if "skip:http_ratelimit" in labels:
                skip_ratelimit_seen = True
        else:
            rule["scope_down"] = {"skip_all_remaining_custom_rules": skip_all_remaining_seen}
    return skip_ratelimit_seen


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 3:
        print("Usage: waf-split-by-host.py <config_path> <output_dir>", file=sys.stderr)
        sys.exit(1)

    config_path = os.path.expanduser(sys.argv[1])
    output_dir = os.path.expanduser(sys.argv[2])

    with open(os.path.join(output_dir, "waf_ir.json")) as f:
        ir = json.load(f)

    domains = extract_proxied_domains(config_path)
    if not domains:
        print("ERROR: No proxied domains found in DNS.txt", file=sys.stderr)
        print("\n---RESULT---\nSPEC: 1\nSTATUS: FATAL\nACTION: FIX\n"
              "CONTEXT: No proxied domains in DNS.txt")
        sys.exit(2)

    # Collect all rules from all sections
    all_custom = ir.get("custom_rules", {}).get("rules", [])
    all_rate = ir.get("rate_limiting_rules", {}).get("rules", [])
    all_ip_access = ir.get("ip_access_rules", {}).get("rules", [])

    warnings = []
    hostname_lists = {l["name"]: l.get("items", []) for l in ir.get("ip_lists", [])
                      if l.get("conversion") == "hostname_set"}

    # Split per domain
    split_result = {"domains": {}, "match_warnings": warnings}
    global_count = 0
    host_specific_count = 0

    for domain in domains:
        custom_rules = rules_for_domain(all_custom, domain, hostname_lists)
        rate_rules = rules_for_domain(all_rate, domain, hostname_lists)
        ip_rules = [copy.deepcopy(r) for r in all_ip_access]  # always global

        # Re-derive scope_down for this domain's custom rules
        _rederive_scope_down(custom_rules)
        # Re-derive scope_down for rate rules
        skip_ratelimit = any(
            "skip:http_ratelimit" in r.get("labels", [])
            for r in custom_rules if r.get("action") == "skip"
        )
        for rr in rate_rules:
            rr["scope_down"] = {"skip_http_ratelimit": skip_ratelimit}

        split_result["domains"][domain] = {
            "custom_rules": custom_rules,
            "rate_limiting_rules": rate_rules,
            "ip_access_rules": ip_rules,
        }

    # Report rules no WebACL carries, and count global vs host-specific
    used = {(k, r["position"]) for d in split_result["domains"].values()
            for k in ("custom_rules", "rate_limiting_rules") for r in d[k]}
    for key, rules in (("custom_rules", all_custom), ("rate_limiting_rules", all_rate)):
        for rule in rules:
            if rule.get("convertibility") == "no":
                continue
            tree = _rule_tree(rule)
            if tree and any(l.get("field") == "http.host" for l in iter_leaves(tree)):
                host_specific_count += 1
            else:
                global_count += 1
            if (key, rule["position"]) not in used:
                warnings.append(f"{'Custom' if key == 'custom_rules' else 'Rate limiting'} rule "
                                f"{rule['position']} '{rule['name']}' matches no proxied domain in DNS.txt, "
                                f"so no WebACL contains it.")

    # Preserve top-level IR fields
    split_result["url_normalization"] = ir["url_normalization"]
    split_result["ip_lists"] = ir.get("ip_lists", [])
    split_result["skip_labels_present"] = ir.get("custom_rules", {}).get("skip_labels_present", {})
    split_result["non_convertible_notes"] = ir.get("non_convertible_notes", [])

    out_path = os.path.join(output_dir, "waf_ir_split.json")
    with open(out_path, "w") as f:
        json.dump(split_result, f, indent=2, ensure_ascii=False)

    for w in warnings:
        print(f"  WARN: {w}", file=sys.stderr)

    print(f"OK: {len(domains)} domains, {global_count} global rules, "
          f"{host_specific_count} host-specific rules → {out_path}")
    print(f"\n---RESULT---\nSPEC: 1\nSTATUS: OK\nOUTPUT_FILE: {out_path}\n"
          f"DOMAINS: {len(domains)}\nGLOBAL_RULES: {global_count}\n"
          f"HOST_SPECIFIC_RULES: {host_specific_count}")


if __name__ == "__main__":
    main()

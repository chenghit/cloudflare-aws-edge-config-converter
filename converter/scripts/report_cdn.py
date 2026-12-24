"""CDN part of migration-report.html. Reads only files the CDN stages wrote."""
import glob
import json
import os
import shlex
from collections import Counter

from cdn_common import QUOTA_RAISE, QUOTA_REDESIGN, derive_cert_domain
from report_blocks import (Data, Html, Mono, code, collapsed, details, heading, inline, items, long_table,
                           names, note, para, table)

CDN_DIR = "cloudflare-to-aws-cdn"
TF = f"{CDN_DIR}/terraform"


def _read(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def load(out):
    """Everything the page needs, or None when no CDN pipeline ran."""
    root = os.path.join(out, CDN_DIR)
    if not os.path.isdir(root):
        return None
    ir_dir = os.path.join(root, "ir")
    scope = _read(os.path.join(ir_dir, "domain_scope.json"), {})
    summary = _read(os.path.join(ir_dir, "cdn_summary.json"), {})
    skipped = {s.get("hostname"): s.get("reason", "") for s in summary.get("skipped_details", [])}
    domains, missing = [], []
    for d in scope.get("domains", []):
        host = d["hostname"]
        ir = _read(os.path.join(ir_dir, "final", f"{host}.json"))
        if ir and host not in skipped:
            domains.append(ir)
        else:
            err = _read(os.path.join(ir_dir, "accumulator", f"{host}.error.json"), {}).get("error")
            missing.append((host, skipped.get(host) or err or "No result was written for this domain"))
    return {"root": root, "scope": scope, "summary": summary, "domains": domains, "missing": missing,
            "policies": _read(os.path.join(ir_dir, "dedup_manifest.json"), {}).get("policies", {}),
            "functions": _read(os.path.join(ir_dir, "cff_dedup_manifest.json"), {})}


def failure(cdn):
    """Why the run did not finish, or None."""
    s = cdn["summary"]
    if "js_validation" in s:
        return None
    stages = [("DNS parsing", bool(cdn["scope"])), ("finalize", bool(s)),
              ("JavaScript generation", "cff_total" in s), ("JavaScript validation", False)]
    stopped = next(name for name, done in stages if not done)
    return [f"The CDN pipeline stopped at or before this stage: {stopped}. The output of the last script names the cause."]


def failed_domains(cdn):
    """[(host, reason)] of domains that must not be deployed."""
    rows = list(cdn["missing"])
    seen = {h for h, _ in rows}
    for f in cdn["summary"].get("js_failed", []):
        rows.append((f["hostname"], f"{f['status']}: {f['detail']}"))
        seen.add(f["hostname"])
    for f in cdn["summary"].get("js_validation", {}).get("failed", []):
        if f["hostname"] not in seen:
            rows.append((f["hostname"], "JavaScript validation failed: " + ", ".join(f["checks"])))
    return rows


def excluded_domains(cdn):
    return [(d["hostname"], f"{d.get('record_type', '')} {d.get('origin_content', '')}".strip(), d["reason"])
            for d in cdn["scope"].get("excluded_domains", [])]


def blockers(cdn):
    """(items that need a redesign, items that need a quota increase)"""
    found = list(dict.fromkeys(cdn["summary"].get("warnings", [])))
    return ([w for w in found if w.startswith(QUOTA_REDESIGN)], [w for w in found if w.startswith(QUOTA_RAISE)])


def _rule_names(ir):
    """Cloudflare rule ID → description, collected from everything that carries both."""
    found, stack = {}, [ir.get("cache_behaviors", [])]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if node.get("cf_source_rule") and node.get("description"):
                # Entries for one setting of a rule add its name at the end, so take the shortest.
                found[node["cf_source_rule"]] = min(found.get(node["cf_source_rule"], node["description"]), node["description"], key=len)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return found


def domain_cell(hosts, total):
    return f"All {total}" if total > 1 and len(hosts) == total else names(sorted(hosts))


def results(cdn):
    """The CDN part of the appendix."""
    s, irs = cdn["summary"], cdn["domains"]
    behaviors = [(ir["metadata"]["hostname"], b) for ir in irs for b in ir["cache_behaviors"]]
    out = [heading(3, "Generated CloudFront resources"),
           table(["Resource", "Count"], [
               ["CloudFront distributions", len(irs)], ["Cache behaviors", len(behaviors)],
               ["Unique cache, origin request and response headers policies", s.get("total_policies", "")],
               ["CloudFront Functions after sharing", s.get("cff_total", "")],
               ["CloudFront KeyValueStores after sharing", s.get("kvs_total", "")]])]
    return (out + _not_converted(cdn) + _without_domain(s) + _lossy(cdn) + _ignored(s) + _messages(s) + _overlaps(behaviors)
            + _facts(cdn, behaviors) + _resources(cdn))


def default_caching(irs):
    hosts = [ir["metadata"]["hostname"] for ir in irs
             if any(b.get("cache_decision") == "default_caching" for b in ir["cache_behaviors"])]
    if not hosts:
        return []
    return [heading(3, "Do you need Cloudflare's default caching?", "cdn-default-caching"),
            para("Cloudflare caches files by their extension (`.js`, `.css`, `.jpg` and about 50 others), for two hours if the origin sends no "
                 "`Cache-Control`. It does not cache HTML or API responses. CloudFront has no such rule, so a CloudFront Function does this "
                 "check. It runs on each request to the cache behaviors whose caching no Cache Rule decides."),
            para("A function costs $0.10 per million requests, about $10 for 100 million, on top of the CloudFront request price. If a cache "
                 "behavior has other rules that need the function, turning the check off saves nothing there."),
            table(["Your origin", "What to do"], [
                ["Sends `Cache-Control` for static files, and `no-store` or `private` for pages and API responses that must not be cached",
                 "You do not need the check. Turn it off."],
                ["Sends no `Cache-Control` for some of them, or you are not sure", "Leave it on, which is the default."]]),
            para("To turn it off for a domain, set `cloudflare_default_caching` to `false` in its folder and apply again. CloudFront then "
                 "follows the origin's `Cache-Control` and keeps nothing that comes without it."),
            code("echo 'cloudflare_default_caching = false' > caching.auto.tfvars\nterraform apply"),
            details(f"Show the {len(hosts)} domains with this check", items([Data(h) for h in sorted(hosts)]))]


def _without_domain(s):
    rows = [[r["type"], Data(r["rule"]), Mono(r["expression"])] for r in s.get("rules_without_domain", [])]
    if not rows:
        return []
    return [heading(3, "Rules that apply to none of the converted domains", "cdn-without-domain"),
            para("These rules are on in Cloudflare, but their host name is not one of the converted domains. Check for a typing error, a deleted "
                 "DNS record or a record that is not proxied. Nothing was generated for them."),
            long_table(["Type", "Rule", "Expression or source URL"], rows, "rules")]


# What the report calls the settings that apply to a part of a rule's paths.
SETTINGS = {"ttl_override": "edge TTL", "ttl_respect_origin": "edge TTL", "cache_key": "cache key", "origin": "origin",
            "compression": "compression", "rhp_security": "response header", "rhp_custom": "response header",
            "rhp_remove": "removal of a response header"}
PARTLY = ("The path of the rule overlaps another cache behavior only in part, and CloudFront cannot apply a setting to part of a cache "
          "behavior. Scope the rules so that one path contains the other, or set the value at the origin.")


def nc_rows(cdn):
    """[{rule, reason, type, uncached, varies, hosts, places}] of the settings without a conversion.
    places: {(setting, rule path, cache behavior): hosts}"""
    ids, rows = {}, {}
    for ir in cdn["domains"]:
        ids.update(_rule_names(ir))
    for ir in cdn["domains"]:
        for b in ir["cache_behaviors"]:
            for nc in b.get("non_convertible", []):
                if nc.get("type") == "shadowed_rule":
                    continue
                rule = nc.get("description") or ids.get(nc.get("cf_source_rule")) or nc.get("cf_source_rule", "")
                partly = "scope" in nc
                varies = nc.get("varies", "") if not b["origin"].get("s3_origin") else ""
                reason = PARTLY if partly else nc.get("reason", "")
                row = rows.setdefault((rule, reason, varies), {
                    "rule": rule, "reason": reason, "type": nc.get("rule_type", ""), "uncached": bool(nc.get("uncached")),
                    "varies": varies, "hosts": set(), "places": {}})
                row["hosts"].add(ir["metadata"]["hostname"])
                place = (SETTINGS.get(nc["setting"], nc["setting"]), nc["scope"], nc["behavior"]) if partly else ("", "", b["path_pattern"])
                row["places"].setdefault(place, set()).add(ir["metadata"]["hostname"])
    return list(rows.values())


def _not_converted(cdn):
    total = len(cdn["domains"])
    out = [heading(3, "Settings that were not converted", "cdn-not-converted")]
    groups = {}
    for r in nc_rows(cdn):
        rules = groups.setdefault(r["reason"], {})
        g = rules.setdefault(r["rule"], {"hosts": set(), "places": {}})
        g["hosts"] |= r["hosts"]
        for place, hosts in r["places"].items():
            g["places"].setdefault(place, set()).update(hosts)
    if not groups:
        return out + [para("None.")]
    rows = []
    for reason, rules in groups.items():
        where = []
        for rule, g in rules.items():
            if any(p[1] for p in g["places"]):
                where.append(details(Data(rule), _overlap_table(g["places"], total)))
            elif any(p[2] not in ("default", "*") for p in g["places"]):
                where.append(names(sorted({p[2] for p in g["places"]})))
        rows.append([names(rules, 6), reason, domain_cell(set().union(*(g["hosts"] for g in rules.values())), total),
                     Html("".join(where))])
    return out + [para("These settings are missing on CloudFront. Other settings of the same rule may still be converted."),
                  collapsed("reasons", rows, table(["Cloudflare rules", "Reason", "Domains", "Where"], rows))]


def _overlap_table(places, total):
    """places: {(setting, rule path, cache behavior): hosts}. Paths, behaviors and settings that
    occur in the same combinations share a row; ungrouped this is hundreds of rows."""
    settings = {}
    for (setting, scope, behavior), hosts in places.items():
        settings.setdefault((scope, behavior, tuple(sorted(hosts))), []).append(setting)
    by_scope, rows = {}, {}
    for (scope, behavior, hosts), kinds in settings.items():
        by_scope.setdefault((scope, tuple(sorted(kinds)), hosts), []).append(behavior)
    for (scope, kinds, hosts), behaviors in by_scope.items():
        rows.setdefault((tuple(sorted(behaviors)), kinds, hosts), []).append(scope)
    return table(["Path of the rule", "Overlaps these cache behaviors", "Settings", "Domains"],
                 [[names(sorted(scopes)), names(behaviors), names(kinds, 9), domain_cell(hosts, total)]
                  for (behaviors, kinds, hosts), scopes in rows.items()])


def lossy_groups(cdn):
    """{difference: (rules, hosts)}"""
    ids, groups = {}, {}
    for ir in cdn["domains"]:
        ids.update(_rule_names(ir))
    for it in cdn["summary"].get("lossy_details", []):
        g = groups.setdefault(it["reason"], (set(), set()))
        g[0].update(str(ids.get(k[1], k[1])) for k in it["source_keys"])
        g[1].add(it["hostname"])
    return groups


def _lossy(cdn):
    groups = lossy_groups(cdn)
    if not groups:
        return []
    rows = [[names(sorted(rules)), reason, domain_cell(hosts, len(cdn["domains"]))] for reason, (rules, hosts) in groups.items()]
    return [heading(3, "Settings that behave differently", "cdn-lossy"),
            para("These settings are deployed, with a known difference that you accept when you deploy."),
            collapsed("differences", rows, table(["Cloudflare rules", "Difference", "Domains"], rows))]


def _ignored(s):
    ignored = s.get("ignored_features", {})
    out = [heading(3, "Active Cloudflare features outside this conversion", "cdn-ignored")]
    active, unknown = ignored.get("active_abandoned", []), ignored.get("unknown_active", [])
    if not active and not unknown:
        return out + [para("None found in the backup.")]
    if active:
        out += [para("These features are on in your zone. The converter does not read them, so CloudFront gets nothing for them."),
                items([Data(x) for x in active])]
    if unknown:
        out += [para("These backup files contain settings that the converter does not know:"), items([Data(x) for x in unknown])]
    return out


def _messages(s):
    counted = Counter(s.get("warnings", []))
    rows = [[w, n if n > 1 else ""] for w, n in counted.items()
            # shown at the top of the page, or in the list of settings that behave differently
            if not w.startswith((QUOTA_RAISE, QUOTA_REDESIGN, "LOSSY_WITH_WARNING"))]
    if not rows:
        return []
    return [heading(3, "CDN messages", "cdn-messages"),
            para("Everything the converter reported. What needs your attention is also in the risks and decisions above."),
            collapsed("messages", rows, table(["Message", "Domains"], rows))]


def _overlaps(behaviors):
    rows = [[Data(h), Mono(b["path_pattern"]), nc["reason"]] for h, b in behaviors if b.get("shadowed")
            for nc in b.get("non_convertible", []) if nc.get("type") == "shadowed_rule"]
    if not rows:
        return []
    return [heading(3, "Cache behaviors that may never match", "cdn-shadowed"),
            para("CloudFront uses the first behavior whose path matches. A broader path earlier in the list can hide these behaviors."),
            long_table(["Domain", "Path pattern", "Reason"], rows, "behaviors")]


def _facts(cdn, behaviors):
    out = [heading(3, "General differences between Cloudflare and CloudFront"), items([
        "CloudFront Functions do not run on viewer responses when the origin returns HTTP 400 or higher. Cloudflare applies response "
        "header rules to all responses. A Lambda@Edge origin-response function runs on all origin responses.",
        "Cloudflare and CloudFront use different IP geolocation data. A request near a border can get another country, region or city. "
        "Test rules that depend on location with real addresses.",
        "CloudFront redirects every `http://` request to `https://` before a rule runs. In CDN rules, `http.request.full_uri` therefore "
        "always starts with `https://`.",
        "Cloudflare caches files with certain extensions for two hours when the origin sends no `Cache-Control`, and does not cache "
        "anything else. CloudFront has no such rule. The CloudFront Functions reproduce it, except where a Cache Rule already decides.",
        "CloudFront provides only the first-level subdivision of a country. `ip.src.subdivision_2_iso_code` is not converted."])]
    if any("CIDR" in nc.get("reason", "") for _, b in behaviors for nc in b.get("non_convertible", [])):
        out.append(details("Match CIDR ranges: WAF + Custom Header Pattern",
                           para("CloudFront Functions cannot match CIDR ranges. AWS WAF runs first and can pass the result on:"),
                           items(["Create an AWS WAF IP set with the ranges.",
                                  "Add a WAF rule with the **Count** action that matches the IP set and inserts a request header, for example "
                                  "`ip-match: list1`. AWS WAF adds the prefix `x-amzn-waf-` to the name.",
                                  "Add a rule that blocks requests that already carry a header starting with `x-amzn-waf-`, so that nobody can send it themselves.",
                                  "Attach the WebACL to the distribution.",
                                  "Check `request.headers['x-amzn-waf-ip-match']` in the CloudFront Function and act on it."], ordered=True)))
    return out


def _resources(cdn):
    out = [heading(3, "Shared and per-domain resources"),
           para("Each domain has one distribution. Domains with identical functions, KeyValueStores or policies share them. A function is "
                "attached only to cache behaviors that need it: behaviors with a rule of their own, or all behaviors when the zone has "
                "a rule without a path condition.")]
    profiles = {}
    for host, r in cdn["functions"].get("resources_per_domain", {}).items():
        profiles.setdefault((r["viewer_request"], r["viewer_response"], r["kvs"]), []).append(host)
    if profiles:
        out.append(long_table(["Domains", "Viewer request function", "Viewer response function", "KeyValueStore"],
                              [[names(hosts), *map(Data, key)] for key, hosts in
                               sorted(profiles.items(), key=lambda x: -len(x[1]))], "combinations"))
    shared = [[Mono(pid), v["type"].replace("_", " "), v["count"], Data(v.get("sample_hostname", ""))]
              for pid, v in sorted(cdn["policies"].items()) if v["count"] > 1]
    if shared:
        out.append(details(f"Show {len(shared)} shared policies",
                           table(["Policy", "Type", "Cache behaviors", "Example domain"], shared)))
    out.append(details("Change the setup after deployment", items([
        "**Rules for all domains:** edit the shared functions in `terraform/shared/functions/` and apply `terraform/shared`.",
        "**Logic for one domain:** wrap it in `if (event.request.headers.host.value === 'your-domain') { ... }` in the shared function, "
        "or add a separate function in the domain's `functions.tf` and point `locals.viewer_request_arn` to it.",
        "**Fewer function calls:** delete a behavior's `function_associations` block in `main.tf`. Rules without a path condition then no "
        "longer apply to that path.",
        "**Remove a domain:** run `terraform destroy` in its folder."])))
    return out


def certificate_rows(irs):
    groups = {}
    for ir in irs:
        m = ir["metadata"]
        groups.setdefault(m.get("cert_domain") or derive_cert_domain(m["hostname"], m.get("apex_domain", "")), []).append(m["hostname"])
    return [[Mono(san), names(sorted(hosts), 4)] for san, hosts in sorted(groups.items())]


def deploy_steps(cdn, waf_acls=None):
    """[(title, blocks)]. waf_acls: {host: WebACL name}, or {} for the two WebACLs of the default mode."""
    bad = {h for h, _ in failed_domains(cdn)}
    irs = [ir for ir in cdn["domains"] if ir["metadata"]["hostname"] not in bad]
    folders = " ".join(shlex.quote(ir["metadata"]["sanitized_name"]) for ir in irs)
    each = 'for name in "${domains[@]}"; do\n  d=' + TF + '/domains/$name\n'
    steps = [("List the domains to deploy", [
        para("The loops in the next steps use this list. Run it again if you open a new shell."
             + (" The domains that failed are not in it." if bad else "")),
        code(f"domains=({folders})")]),
        ("Check the ACM certificates", [
        para("Every distribution needs an issued certificate in `us-east-1` before `terraform apply`. A wildcard covers one level only: "
             "`*.example.com` covers `www.example.com`, but neither `example.com` nor `app.eu.example.com`. One certificate can contain "
             "several of these names."),
        table(["Name the certificate must contain", "Domains"], certificate_rows(irs)),
        para("The script below finds a matching certificate for each domain and saves its ARN in `certs.auto.tfvars.json`. It needs `boto3` "
             "and permission for `acm:ListCertificates` and `acm:DescribeCertificate`. If a domain has no matching certificate, it stops "
             "and tells you what to create."),
        code(f"(cd {TF} && ./resolve-certs.py)"),
        para("To use another certificate, pass `-var 'cert_arn_<domain folder>=arn:...'` to `terraform apply` in the domain's folder.")])]
    if waf_acls is not None:
        steps.append(("Put the WebACL into the Terraform files", _waf_blocks(irs, waf_acls)))
    steps += [
        ("Turn on the Terraform plugin cache", [
            para("Each domain is a separate Terraform folder. Without a cache, every `terraform init` downloads the AWS provider again "
                 "(about 800 MB). Run this in the shell you use for the next steps:"),
            code('export TF_PLUGIN_CACHE_DIR="$HOME/.terraform.d/plugin-cache"\nmkdir -p "$TF_PLUGIN_CACHE_DIR"'),
            para("Do not write `$HOME` in `~/.terraformrc` instead. Terraform may create a folder with the literal name `$HOME`, and the "
                 "cache then has no effect.")]),
        ("Deploy the shared resources", [
            para("The domains look up these policies and functions by name, so they must exist first."),
            code(f"(cd {TF}/shared && terraform init && terraform apply)")]),
        ("Deploy the domains", [
            para("Try one domain first. Do not add `-upgrade`: it contacts the registry for every domain and often makes `terraform init` hang."),
            code(f"(cd {TF}/domains/{shlex.quote(irs[0]['metadata']['sanitized_name']) if irs else '<domain>'} && terraform init && terraform apply)"),
            para("Then deploy all of them. This loop does not ask for confirmation:"),
            code(each + '  echo "Deploying $name"\n'
                 '  (cd "$d" && terraform init && terraform apply -auto-approve) || break\ndone')])]
    if any(any(ir["metadata"].get("kvs_requirements", {}).values()) for ir in irs):
        steps.append(("Fill the KeyValueStores", [
            para("Run this after `terraform apply` succeeded. The API needs SigV4a signing, so install `boto3` with the CRT extra."),
            code(f"pip install 'boto3[crt]'\n[ -f {TF}/shared/seed-kvs.py ] && (cd {TF}/shared && python3 seed-kvs.py)\n"
                 + each + '  [ -f "$d/seed-kvs.py" ] && (cd "$d" && python3 seed-kvs.py)\ndone')]))
    if cdn["summary"].get("s3_oac_bucket_policy_required"):
        hosts = sorted(ir["metadata"]["hostname"] for ir in irs
                       if any(b.get("origin", {}).get("s3_origin") for b in ir["cache_behaviors"]))
        steps.append(("Update the S3 bucket policy", [
            para(Html("These domains use an S3 origin: " + ", ".join(inline(Data(h)) for h in hosts) + ".")),
            para("CloudFront signs its requests, but S3 answers 403 until the bucket policy allows the distribution. Add this statement "
                 "with your own ARNs:"), code(BUCKET_POLICY)]))
    steps += [
        ("Test before you change DNS", [
            para("Your live traffic still goes through Cloudflare. Each domain folder has a test script for redirects, error pages and "
                 "headers. It lists the rules that you have to test by hand as SKIP."),
            code(each + '  DIST=$(cd "$d" && terraform output -raw distribution_domain_name 2>/dev/null)\n'
                 '  [ -n "$DIST" ] && (cd "$d" && python3 test-cdn-rules.py "$DIST")\ndone')]),
        ("Change DNS", [
            para("This tool does not touch DNS. When your tests pass, point each domain to its distribution with a CNAME record, or an "
                 "ALIAS record at the zone apex. Start with a domain that carries little traffic."),
            code(each + '  echo "$name: $(cd "$d" && terraform output -raw distribution_domain_name)"\ndone')])]
    return steps


def _waf_blocks(irs, waf_acls):
    setup = ('set_acl() {   # set_acl <domain folder> <WebACL name>\n'
             f'  f="{TF}/domains/$1/main.tf"\n'
             '  grep -q web_acl_id "$f" && return\n'
             "  arn=$(aws wafv2 list-web-acls --scope CLOUDFRONT --region us-east-1 --limit 100 \\\n"
             "    --query \"WebACLs[?Name=='$2'].ARN\" --output text)\n"
             '  [ -n "$arn" ] || { echo "WebACL $2 not found"; return 1; }\n'
             "  awk -v arn=\"$arn\" '{print} /^module \"cdn_/{print \"  web_acl_id = \\\"\" arn \"\\\"\"}' \"$f\" > \"$f.tmp\" && mv \"$f.tmp\" \"$f\"\n"
             '}')
    out = [para("The distribution takes the WebACL ARN from `web_acl_id` in the `module` block of the domain's `main.tf`. These commands look "
                "up the ARN and add that line. Run them after the WAF deployment has finished."), code(setup)]
    if waf_acls:
        rows = [(ir["metadata"]["sanitized_name"], waf_acls[ir["metadata"]["hostname"]]) for ir in irs
                if ir["metadata"]["hostname"] in waf_acls]
        lines = code("\n".join(f"set_acl {shlex.quote(folder)} {shlex.quote(acl)}" for folder, acl in rows))
        return out + [details(f"Show the commands for {len(rows)} domains", lines) if len(rows) > 12 else lines]
    return out + [para("Use `waf-api-file` for domains that serve only an API or files, and `waf-website` for the others. For example, run the "
                       "API domains first. The loop leaves domains alone that already have a WebACL."),
                  code('set_acl <api domain folder> waf-api-file\nfor name in "${domains[@]}"; do set_acl "$name" waf-website; done')]


def troubleshooting():
    return [heading(3, "If a CDN deployment step fails"), table(["What you see", "What to do"], [
        ["`terraform init`: the cached package does not match the checksums in the dependency lock file",
         "Run `terraform init -upgrade` once in that domain folder, then use plain `terraform init` again."],
        ["`terraform init` hangs for minutes", "Turn on the plugin cache and remove `-upgrade`."],
        ["`seed-kvs.py`: signing, NoCredentialProviders or SigV4a error", "Run `pip install 'boto3[crt]'`."],
        ["`seed-kvs.py`: `KVS ARN must be a valid ARN`", "`terraform apply` did not finish. Run it again, then run the script."],
        ["CloudFront answers 502 for every request to an https origin",
         "CloudFront checks the origin's certificate. See the risk about the origin certificate at the top of this page."]])]


BUCKET_POLICY = """{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "AllowCloudFrontOAC",
    "Effect": "Allow",
    "Principal": {"Service": "cloudfront.amazonaws.com"},
    "Action": "s3:GetObject",
    "Resource": "<BUCKET_ARN>/*",
    "Condition": {"StringEquals": {"AWS:SourceArn": "<DISTRIBUTION_ARN>"}}
  }]
}"""

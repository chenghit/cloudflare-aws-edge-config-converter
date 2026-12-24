"""WAF part of migration-report.html. Reads only files the WAF pipeline wrote."""
import json
import os
import re
import shlex
from collections import Counter

from report_blocks import (Data, Mono, code, collapsed, details, heading, items, long_table, names,
                           note, para, table)

SECTIONS = (("ip_access_rules", "IP access"), ("custom_rules", "Custom"),
            ("rate_limiting_rules", "Rate limiting"))
WAF_DIR = "cloudflare-to-aws-waf"


def _read(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def load(out):
    """Everything the page needs, or None when no WAF pipeline ran."""
    root = os.path.join(out, WAF_DIR)
    if not os.path.isdir(root):
        return None
    ir_dir = os.path.join(root, "ir")
    log = ""
    if os.path.exists(os.path.join(ir_dir, "pipeline.log")):
        with open(os.path.join(ir_dir, "pipeline.log"), errors="replace") as f:
            log = f.read()
    return {"root": root, "meta": _read(os.path.join(ir_dir, "waf_metadata.json")),
            "ir": _read(os.path.join(ir_dir, "waf_ir.json")) or {}, "log": log}


def rules(waf):
    for key, label in SECTIONS:
        section = waf["ir"].get(key)
        for rule in (section.get("rules", []) if isinstance(section, dict) else []):
            yield label, rule


def failure(waf):
    """Why the run did not finish, or None."""
    meta = waf["meta"]
    if meta and not meta.get("errors"):
        return None
    if meta:
        return meta["errors"]
    found = re.findall(r"^\s*(?:CONTEXT|ERROR): (.+)$", waf["log"], re.M)
    return list(dict.fromkeys(found)) or ["The pipeline stopped before it wrote a result. See ir/pipeline.log."]


def blockers(waf):
    return list((waf["meta"] or {}).get("blocked_items", []))


def warnings(waf):
    backups = re.findall(r"^WARNING: (.+)$", waf["log"], re.M)
    return list(dict.fromkeys(backups + (waf["meta"] or {}).get("warnings", [])))


def needs_bucket(waf):
    return waf["meta"].get("template_count", 1) > 1 or waf["meta"].get("compact_size", 0) > 51200


def stacks(waf):
    """[(template file, stack name)] in deployment order."""
    files = waf["meta"].get("template_files", ["waf-cloudformation.json"])
    if len(files) == 1:
        return [(files[0], "cloudflare-waf-migration")]
    return [(f, f[:-len(".json")].replace("waf-cloudformation-", "cloudflare-waf-")) for f in files]


def notes_by_rule(waf):
    """{rule id: its non-convertible notes}. Names are not unique on Cloudflare."""
    found = {}
    for n in waf["ir"].get("non_convertible_notes", []):
        found.setdefault(n["rule_id"], []).append(n)
    return found


def left_out(waf):
    return [r for _, r in rules(waf) if r.get("convertibility") == "no"]


def match_warnings(waf):
    """Converted rules that match other requests than intended."""
    return (waf["meta"] or {}).get("match_warnings", [])


def has_differences(waf):
    return any(r.get("conversion_notes") or r.get("_note") for _, r in rules(waf))


def results(waf, verify_script):
    meta = waf["meta"]
    split = meta.get("mode") == "split"
    counts = {label: Counter() for _, label in SECTIONS}
    for label, rule in rules(waf):
        counts[label][rule.get("convertibility", "yes")] += 1
    out = [heading(3, "WAF rules"),
           table(["Cloudflare rules", "Converted", "Partly converted", "Not converted"],
                 [[label, c["yes"], c["partial"], c["no"]] for label, c in counts.items()]),
           para("Disabled Cloudflare rules are not converted and not counted.")]
    out += _not_converted(waf) + _pruned(waf) + _no_effect(waf) + _notes(waf)

    wcu = meta.get("wcu_per_webacl", {})
    refs = meta.get("ref_counts_per_webacl", {})
    domains = meta.get("webacl_domains", {})
    out += [heading(3, "WebACLs and quotas"),
            para("Each domain has its own WebACL." if split else
                 "`waf-website` is for websites. It includes search engine labels, Anti-DDoS with Challenge, and "
                 "the always-on challenge rule. `waf-api-file` is for APIs and file downloads. Its Anti-DDoS rule "
                 "has Challenge turned off and Block sensitivity set to MEDIUM."),
            long_table(["WebACL"] + (["Domain"] if split else []) + ["WCU (local calculation)", "Reference statements"],
                       [[Mono(n)] + ([Data(domains.get(n, ""))] if split else []) + [wcu[n], f"{refs.get(n, 0)} of 50"]
                        for n in sorted(wcu)], "WebACLs"),
            para("AWS charges extra for a WebACL above 1,500 WCU until January 31, 2027. From February 1, 2027, WCU no longer changes the "
                 "price, but a WebACL above 2,500 WCU needs a limit increase through Service Quotas. The maximum is 5,000. Your AWS "
                 "account team can help you reduce the WCU of a WebACL."),
            table(["Resource", "Used", "Default quota"],
                  [["IP sets", meta.get("ip_sets_total", 0), "100 per Region, can be raised"],
                   ["WebACLs", len(wcu), "100 per Region, can be raised"],
                   ["Reference statements in one WebACL", meta.get("max_ref_per_webacl", 0), "50, fixed"],
                   ["Rate-based rules in all WebACLs and rule groups", meta.get("total_rate_based_rules", 0),
                    "10 directly in one WebACL, fixed"]])]
    if meta.get("rule_group_count"):
        out.append(para(f"The converter moved some rules into {meta['rule_group_count']} rule group(s), because a WebACL can hold "
                        "only 10 rate-based rules and 50 reference statements directly. The rules work the same way there."))
    if meta.get("dedup"):
        out.append(para("Inline IP sets with the same addresses were merged to stay within the IP set quota. Rules that "
                        "used separate lists now share one IP set, so an edit affects all of them."))
    if split:
        out.append(para("Cloudflare counts a rate limit across all domains of a zone. With one WebACL per domain, each domain "
                        "has its own counter, so a client that visits several domains gets a separate limit on each."))
    out += [heading(4, "Optional: check WCU against AWS"),
            para("The WCU numbers come from a local calculation. This command compares the `Capacity` of each rule group with "
                 "AWS `CheckCapacity` and corrects that number in the template if needed. It never changes a rule."),
            code(f'python3 {shlex.quote(verify_script)} {shlex.quote(waf["root"])} --profile <your-aws-profile>')]
    return out


def _not_converted(waf):
    missing, notes = left_out(waf), notes_by_rule(waf)
    out = [heading(3, "Rules that were not converted", "waf-not-converted")]
    if not missing:
        return out + [para("None.")]
    groups = {}
    for r in missing:
        for n in notes[r["id"]]:
            groups.setdefault((n.get("field", ""), n.get("reason", ""), n.get("aws_equivalent", ""),
                               n.get("manual_action", "")), []).append(r["name"])
    rows = [[names(r, 6), Mono(f), reason, aws, todo] for (f, reason, aws, todo), r in groups.items()]
    out += [para("These rules are missing on AWS. Decide for each one whether you need to create it by hand."),
            collapsed("reasons", rows, table(["Rules", "Field", "Reason", "Closest AWS option", "What to do"], rows))]
    shown = [[Data(r["name"]), Mono(r["expression"])] for r in missing if r.get("expression")]
    if shown:
        out.append(details("Show the Cloudflare expressions of these rules", table(["Rule", "Expression"], shown)))
    return out


def _pruned(waf):
    out = [heading(3, "Partly converted rules", "waf-partial")]
    partial = [(label, r) for label, r in rules(waf) if r.get("convertibility") == "partial"]
    if not partial:
        return out + [para("None.")]
    notes = notes_by_rule(waf)
    rows = [[Data(r.get("name", "")), label, Data(r.get("action", "")), Mono(r.get("non_convertible_reason", "")),
             "; ".join(dict.fromkeys(n.get("aws_equivalent", "") for n in notes[r["id"]])),
             Mono(r.get("expression", ""))] for label, r in partial]
    return out + [
        para("AWS WAF has no match for some Cloudflare fields. The converter removed those terms and kept the rest of the "
             "rule, so each rule below matches different traffic than it did on Cloudflare. "
             "**Review every rule in this table before you deploy.**"),
        collapsed("rules", rows, table(["Rule", "Type", "Action", "Removed", "Closest AWS option", "Cloudflare expression"], rows)),
        details("How removing a term changes a rule",
                para("`X` is the removed term. Inside an `and`, the converter removes the whole bracket that contains `X`."),
                table(["Expression", "What the rule matches now"], [
                    ["`A and X`", "More: it becomes `A`"],
                    ["`A or X`", "Less: it becomes `A`"],
                    ["`not (A and X)`", "Less: it becomes `not A`"],
                    ["`not (A or X)`", "More: it becomes `not A`"],
                    ["`B and (any bracket with X)`", "More: it becomes `B`"],
                    ["`not (B and (any bracket with X))`", "Less: it becomes `not B`"],
                    ["A rate limiting rule with only `X`", "More: it counts requests from every IP address"],
                    ["A custom rule with only `X`", "The rule is not generated"]]),
                table(["Action", "If it matches more", "If it matches less"], [
                    ["Block or challenge", "Legitimate requests are blocked or challenged", "Some requests are no longer stopped"],
                    ["Skip or allow", "More requests bypass later rules", "Exempted requests reach later rules and may be blocked"],
                    ["Rate limit", "More requests count, so clients reach the limit sooner",
                     "Fewer requests count, so clients reach it later"],
                    ["Log", "More requests are recorded, traffic is unaffected", "Fewer requests are recorded"]]))]


def _no_effect(waf):
    found = match_warnings(waf)
    if not found:
        return []
    return [heading(3, "Converted rules that need a fix", "waf-no-effect"),
            para("These rules are counted as converted, but they do not work as intended. A list that is missing from the backup is "
                 "replaced by a placeholder that never matches. Under `not`, that makes the rule match every request, and **a block rule then "
                 "blocks all traffic**. Fix the cause and run the conversion again before you deploy."),
            long_table(["Problem"], [[Data(w)] for w in found], "problems")]


def _notes(waf):
    rows = []
    for _, r in rules(waf):
        for text in list(r.get("conversion_notes") or []) + ([r["_note"]] if r.get("_note") else []):
            rows.append([Data(r.get("name", "")), Data(text)])
    out = []
    if rows:
        out += [heading(3, "Converted rules with small differences", "waf-differences"), long_table(["Rule", "Difference"], rows, "differences")]
    found = [w for w in warnings(waf) if w not in match_warnings(waf)]
    if found:
        out += [heading(3, "WAF messages", "waf-messages"), collapsed("messages", found, table(["Message"], [[w] for w in found]))]
    kind = waf["ir"].get("url_normalization")
    out.append(heading(3, "URL path normalization"))
    if waf["ir"].get("url_normalization_note"):
        out.append(para(waf["ir"]["url_normalization_note"] + "."))
    if not kind:
        out.append(para("URL normalization is off in this zone, so path conditions compare the raw path on both sides."))
        return out
    bullets = ["Cloudflare decodes only letters, digits and `- . _ ~`. AWS WAF decodes every encoded character. "
               "`/x/..%2fadmin` can match on AWS and not on Cloudflare."]
    if kind == "rfc3986":
        bullets.append("AWS WAF merges repeated slashes. The Cloudflare setting of this zone does not.")
    bullets += ["AWS WAF drops the slash at the end of a path that finishes with `/.` or `/..`.",
                "A condition that needs a literal `%`, `+` or `//` is compared with less normalization or none. "
                "The table of small differences names those rules."]
    out += [para("Cloudflare normalizes the path before it evaluates rules. The converted rules do the same with AWS WAF text "
                 "transformations. The results differ in a few unusual cases:"), items(bullets)]
    return out


def deploy_steps(waf):
    """[(title, blocks)]"""
    meta = waf["meta"]
    pairs = stacks(waf)
    bucket = needs_bucket(waf)
    lines = [f"cd {WAF_DIR}"]
    for template, stack in pairs:
        lines += ["aws cloudformation deploy \\", f"  --template-file {template} \\", f"  --stack-name {stack} \\"]
        lines += ["  --s3-bucket <your-bucket> \\"] if bucket else []
        lines += ["  --region us-east-1"]
    lines += ["cd .."]
    intro = [para("WAF for CloudFront must be in `us-east-1`. You need AWS CLI v2 and permissions for AWS WAF and CloudFormation.")]
    if len(pairs) > 1:
        intro.append(para(f"The resources are spread over {len(pairs)} templates, because one CloudFormation template can be "
                          "at most 1 MB. Keep this order: the WebACL stacks import the IP sets of the first stack."))
    if bucket:
        intro.append(para(f"The template is {meta.get('compact_size', 0) // 1024} KB. CloudFormation accepts templates over 51 KB only "
                          "from S3, so the command needs a bucket that you own."))
    check = "\n".join(f"aws cloudformation describe-stacks --stack-name {s} --region us-east-1 \\\n"
                      '  --query "Stacks[0].StackStatus"' for _, s in pairs)
    return [("Deploy the WAF stack" + ("s" if len(pairs) > 1 else ""),
             intro + [code("\n".join(lines)), para("Check the result. It must be `CREATE_COMPLETE` or `UPDATE_COMPLETE`."), code(check)])]


def attach_step(waf):
    """For a run without CDN output."""
    return ("Attach the WebACL to your CloudFront distributions", [
        para("Open the WebACL in the AWS WAF console, choose **Associated AWS resources**, and add the distribution. From the "
             "command line, set `WebACLId` to the WebACL ARN with `aws cloudfront update-distribution`. "
             "The command `aws wafv2 associate-web-acl` does not support CloudFront."),
        code("aws wafv2 list-web-acls --scope CLOUDFRONT --region us-east-1 --limit 100 \\\n"
             '  --query "WebACLs[].[Name,ARN]" --output table')])


def after_deploy(waf):
    legacy = waf["meta"].get("mode") != "split"
    return [
        heading(3, "Turn on the managed WAF rules"),
        para("The AWS managed rules only count requests at first. They block nothing until you change them."),
        items(["Watch the WAF logs for one to two weeks and look for legitimate requests that match.",
               "For each managed rule group (Common Rule Set, Known Bad Inputs, SQL injection, IP reputation), set the override "
               "action to **No override** in the console. In the template, change `\"OverrideAction\": {\"Count\": {}}` to "
               "`\"OverrideAction\": {\"None\": {}}` and deploy again."], ordered=True),
        heading(4, "Anti-DDoS rule group"),
        items(["**Websites:** change the override action from Count to None. Challenge is on with HIGH sensitivity, and `/api/` "
               "paths and static files are exempt. Edit `ExemptUriRegularExpressions` if your API uses other paths.",
               "**APIs and file downloads:** " + ("use `waf-api-file`, which already has Challenge turned off, and change the "
               "override action from Count to None." if legacy else "turn Challenge off, set Block sensitivity to MEDIUM, then change "
               "the override action from Count to None. Delete the rules `search-engine-label` and `always-on-challenge`.")]),
        heading(4, "The `always-on-challenge` rule"),
        items(["**Websites:** change the action from Count to Challenge and add your landing pages, for example `/pricing`, to its URI list. "
               "Search engines are already excluded.",
               "**Website and API on one domain:** also exclude every API path. An API client cannot solve a challenge and gets a 202 response.",
               "**APIs and file downloads:** delete the rule."]),
        heading(3, "Update or remove the WAF stacks"),
        para("To update, run the deploy command again with the same stack name. To remove, delete the stacks in reverse order "
             "after you detach the WebACLs from all distributions."),
        code("\n".join(f"aws cloudformation delete-stack --stack-name {s} --region us-east-1"
                       for _, s in reversed(stacks(waf)))),
        para("If you deployed WAF with an older version of this tool that wrote Terraform, run `terraform destroy` in the old "
             f"`{WAF_DIR}/` folder before you deploy these stacks."),
    ]

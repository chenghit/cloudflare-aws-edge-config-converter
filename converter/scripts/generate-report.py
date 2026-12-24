#!/usr/bin/env python3
"""Write migration-report.html, the one document a user opens after a conversion.

Usage:
    python3 generate-report.py <output_dir>

<output_dir> contains cloudflare-to-aws-waf/ and/or cloudflare-to-aws-cdn/. Run it after
the last pipeline, also when a pipeline failed or is blocked. It overwrites the page.

Exit codes: 0 = page written, 1 = nothing to report.
"""
import os
import shlex
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import report_cdn as rc
import report_waf as rw
from cdn_common import emit_result
from report_blocks import (Data, Html, Mono, code, esc, heading, inline, items, long_table, note, page, para, table)

SCRIPTS = os.path.dirname(os.path.abspath(__file__))


def status_waf(waf):
    """(level, headline, explanation)"""
    if rw.failure(waf):
        return "stop", "Conversion failed", "Fix the cause below and run the WAF pipeline again."
    if rw.blockers(waf):
        return "stop", "Do not deploy", "The template was written, but AWS will reject it."
    if any(r.get("convertibility") != "yes" for _, r in rw.rules(waf)):
        return "act", "Review, then deploy", "Some rules were converted only in part or not at all."
    if rw.match_warnings(waf):
        return "act", "Review, then deploy", "Some converted rules do not work as intended."
    if rw.has_differences(waf):
        return "act", "Review, then deploy", "All active rules were converted. Some behave slightly differently."
    return "ok", "Ready to deploy", "All active rules were converted."


def status_cdn(cdn):
    if rc.failure(cdn):
        return "stop", "Conversion failed", "Fix the cause below and run the CDN pipeline again."
    redesign, raises = rc.blockers(cdn)
    if redesign:
        return "stop", "Do not deploy", "The configuration exceeds a fixed CloudFront limit."
    if raises:
        return "stop", "Request a quota increase first", "The configuration is correct, but your account needs a higher quota."
    if rc.failed_domains(cdn):
        return "stop", "Some domains failed", "Do not deploy the domains listed below. The others were converted."
    if cdn["summary"].get("completeness") != "COMPLETE_EXACT" or rc.excluded_domains(cdn) \
            or cdn["summary"].get("ignored_features", {}).get("active_abandoned") or cdn["summary"].get("rules_without_domain"):
        return "act", "Review, then deploy", "Some settings or domains were not converted, or behave differently."
    return "ok", "Ready to deploy", "All settings the converter reads were converted."


def lane(name, size, status):
    level, headline, text = status
    return Html(f'<div class="lane {level}"><span>{esc(name)}</span><b>{inline(headline)}</b>'
                f"<p>{inline(text)}</p><p><span>{inline(size)}</span></p></div>")


def problems(waf, cdn):
    """Everything that stops a deployment, and the domains that are left out."""
    out = []
    for name, found in (("WAF", rw.failure(waf) if waf else None), ("CDN", rc.failure(cdn) if cdn else None)):
        if found:
            out.append(note("stop", heading(3, f"The {name} conversion failed"), items([Data(x) for x in found])))
    if waf and rw.blockers(waf):
        out.append(note("stop", heading(3, "WAF: AWS will reject this template"), items(rw.blockers(waf)),
                        para("Simplify the named rules in Cloudflare, or convert with one WebACL per domain (`--force-split`), and run the "
                             "conversion again.")))
    if cdn:
        redesign, raises = rc.blockers(cdn)
        if redesign:
            out.append(note("stop", heading(3, "CDN: over a fixed CloudFront limit"), items(redesign),
                            para("AWS cannot raise these limits. Reduce the configuration in Cloudflare and run the conversion again.")))
        if raises:
            out.append(note("stop", heading(3, "CDN: request a quota increase"), items(raises),
                            para("You can deploy the generated files unchanged after AWS raises the quota.")))
        failed = rc.failed_domains(cdn)
        if failed:
            out.append(note("stop", heading(3, "Domains that failed"),
                            long_table(["Domain", "Reason"], [[Data(h), Data(r)] for h, r in failed], "failed domains")))
        left_out = rc.excluded_domains(cdn)
        if left_out:
            out.append(note("act", heading(3, "Proxied domains without a distribution"),
                            long_table(["Domain", "DNS record", "Reason"], [[Data(h), Mono(o), r] for h, o, r in left_out], "domains"),
                            para("A domain with an IP address as origin needs a hostname for that origin first.")))
    return out


def before_deploy(waf, cdn):
    todo = []
    if waf and not rw.failure(waf):
        kinds = {r.get("convertibility") for _, r in rw.rules(waf)}
        if "partial" in kinds:
            todo.append(Html('Review the <a href="#waf-partial">partly converted WAF rules</a>. They match different traffic than on Cloudflare.'))
        if rw.match_warnings(waf):
            todo.append(Html('Fix the <a href="#waf-no-effect">converted rules that do not work as intended</a>.'))
        if rw.has_differences(waf):
            todo.append(Html('Read the <a href="#waf-differences">small differences</a> of converted rules.'))
        if rw.left_out(waf):
            todo.append(Html('Decide what to do about the <a href="#waf-not-converted">WAF rules that were not converted</a>.'))
        if rw.needs_bucket(waf):
            todo.append("Prepare an S3 bucket for the CloudFormation template. It is too large for a direct upload.")
        over = waf["meta"].get("webacls_over_free_tier", {})
        if over:
            todo.append("Expect extra WAF charges until January 31, 2027 for WebACLs above 1,500 WCU: "
                        + ", ".join(f"`{n}` ({w})" for n, w in over.items()) + ".")
    if cdn and not rc.failure(cdn):
        s = cdn["summary"]
        if s.get("non_convertible_items"):
            todo.append(Html('Read the list of <a href="#cdn-not-converted">CDN settings that were not converted</a>.'))
        if s.get("lossy_items"):
            todo.append(Html('Accept or work around the <a href="#cdn-lossy">CDN settings that behave differently</a>.'))
        if s.get("ignored_features", {}).get("active_abandoned"):
            todo.append(Html('Find replacements for the <a href="#cdn-ignored">Cloudflare features outside this conversion</a>.'))
        todo.append("Create ACM certificates in `us-east-1` for every domain. The deployment steps list the names they must contain.")
        if s.get("s3_oac_bucket_policy_required"):
            todo.append("Plan a bucket policy change for each S3 origin. Without it, S3 answers 403.")
    return todo


def deployment(out, waf, cdn):
    waf_ok = waf and not rw.failure(waf)
    cdn_ok = cdn and not rc.failure(cdn)
    steps = [("Open a shell with AWS credentials", [
        para("All commands below run from this folder."), code(f'cd {shlex.quote(out)}\nexport AWS_PROFILE=<your-profile>\naws sts get-caller-identity')])]
    if waf_ok:
        steps += rw.deploy_steps(waf)
    if cdn_ok:
        acls = None
        if waf_ok:
            acls = {d: n for n, d in waf["meta"].get("webacl_domains", {}).items()}
        steps += rc.deploy_steps(cdn, acls)
    elif waf_ok:
        steps.append(rw.attach_step(waf))
    body = []
    if (waf_ok and rw.blockers(waf)) or (cdn_ok and (any(rc.blockers(cdn)) or rc.failed_domains(cdn))):
        body.append(note("stop", para("Solve the problems at the top of this page first. These steps are for the deployment after that.")))
    if waf_ok and cdn_ok:
        body.append(para("Deploy WAF first. The CDN configuration then refers to the finished WebACL, so no distribution goes live without it."))
    for i, (title, blocks) in enumerate(steps, 1):
        body += [heading(3, f"{i}. {title}")] + blocks
    if cdn_ok:
        body += rc.troubleshooting()
    return body


def files(waf, cdn):
    rows = []
    if waf and waf["meta"]:
        rows += [[Mono(f"{rw.WAF_DIR}/{f}"), "WAF template, deploy this"] for f, _ in rw.stacks(waf)]
        rows.append([Mono(f"{rw.WAF_DIR}/waf-cloudformation.readable.json"), "The same rules with line breaks, for reading only"])
    if cdn:
        rows.append([Mono(f"{rc.TF}/"), "Terraform for CloudFront, deploy this"])
    rows += [[Mono(f"{d}/ir/"), "Intermediate files of the converter, useful for debugging"]
             for d, present in ((rw.WAF_DIR, waf), (rc.CDN_DIR, cdn)) if present]
    return table(["Path", "Content"], rows)


def build(out):
    waf, cdn = rw.load(out), rc.load(out)
    if not waf and not cdn:
        return None
    source = (waf and waf["ir"].get("source")) or (cdn and cdn["scope"] and {
        "zone": cdn["scope"].get("zone_name"), "backup_time": cdn["scope"].get("backup_timestamp")}) or {}
    zone = source.get("zone") or "unknown zone"
    title = f"{zone}: Cloudflare to AWS migration"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lanes, level = [], []
    if waf:
        st = status_waf(waf)
        n = sum(1 for _ in rw.rules(waf))
        lanes.append(lane("AWS WAF", f"{n} active Cloudflare rules" if n else "", st))
        level.append(st[0])
    if cdn:
        st = status_cdn(cdn)
        n = len(cdn["domains"])
        lanes.append(lane("Amazon CloudFront", f"{n} domain{'s' * (n != 1)}" if n else "", st))
        level.append(st[0])
    body = [heading(1, Data(title)),
            Html(f'<p class="meta">Backup {esc(source.get("backup_time") or "time unknown")}. Report written {now}.</p>\n'),
            Html(f'<div class="lanes">{"".join(lanes)}</div>\n')] + problems(waf, cdn)

    def section(anchor, text, blocks):
        body.extend([heading(2, text, anchor)] + blocks)

    todo = before_deploy(waf, cdn)
    if todo:
        section("before", "Before you deploy", [items(todo)])
    if waf and not rw.failure(waf):
        section("waf", "WAF results", rw.results(waf, os.path.join(SCRIPTS, "waf-verify-wcu.py")))
    if cdn and not rc.failure(cdn):
        section("cdn", "CDN results", rc.results(cdn))
    if (waf and not rw.failure(waf)) or (cdn and not rc.failure(cdn)):
        section("deploy", "Deploy", deployment(out, waf, cdn))
    if waf and not rw.failure(waf):
        section("after", "After deployment", rw.after_deploy(waf))
    section("files", "Files", [files(waf, cdn)])
    return page(title, "".join(body)), "stop" if "stop" in level else "act" if "act" in level else "ok"


def main():
    if len(sys.argv) != 2:
        print("Usage: generate-report.py <output_dir>", file=sys.stderr)
        sys.exit(1)
    out = os.path.abspath(os.path.expanduser(sys.argv[1]))
    built = build(out)
    if built is None:
        emit_result("FATAL", exit_code=1, ACTION="FIX",
                    CONTEXT=f"No {rw.WAF_DIR}/ or {rc.CDN_DIR}/ in {out}. Pass the folder that contains them.")
    path = os.path.join(out, "migration-report.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(built[0])
    emit_result("OK", OUTPUT_FILE=path,
                READY={"stop": "no, see the top of the page", "act": "after review", "ok": "yes"}[built[1]],
                POST_ACTION="Tell the user to open this file. If the user does not work in English, also write "
                            "migration-report_{lang}.html next to it (SKILL.md Step 4b).")


if __name__ == "__main__":
    main()

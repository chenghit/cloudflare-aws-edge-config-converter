"""The risks and decisions of migration-report.html: a fixed catalogue. Each entry has a trigger on
the files of the pipelines, a severity and fixed text. A message that no entry knows is shown in
"Other messages to check", so it can't get lost."""
import re
from collections import Counter

import report_cdn as rc
import report_waf as rw
from cdn_common import QUOTA_RAISE, QUOTA_REDESIGN
from report_blocks import Data, Html, Mono, code, details, heading, inline, items, long_table, names, note, para

SEVERITIES = (
    ("data", "Visitors can get data of other visitors"),
    ("down", "Pages or APIs can stop working"),
    ("protect", "Protection is weaker than on Cloudflare"),
    ("differ", "Functions are missing or work differently"),
)

# Where the messages of the pipelines go: a risk below, "decision", "verdict" (top of the page) or
# "appendix" (needs no action). The first match wins.
ROUTES = [(re.compile(p, re.S), to) for p, to in (
    (rf"^({QUOTA_RAISE}|{QUOTA_REDESIGN}|Domain skipped)", "verdict"),
    (r"^LOSSY_WITH_WARNING", "lossy"),
    # CDN
    (r"^Rewrite rule .* changes the path", "rewritten"),
    (r"^Rule .* ignores upper and lower case", "case"),
    (r"^Rule .* compares the path together with the query", "case"),
    (r"^Origin rule .* also matches requests of the cache behavior", "s3-cookies"),
    (r"^The SSL mode \(`SSL.txt`\) was not read", "ssl-mode"),
    (r"^The rules that turn bulk redirect lists", "bulk-unread"),
    (r"^Cloudflare min_tls_version", "min-tls"),
    (r"^CORS policy", "cors"),
    (r"have a rule without a path condition", "decision"),
    (r"became the viewer protocol policy", "appendix"),
    (r"keeps a copy per full value", "appendix"),
    (r"`Expect-CT`", "appendix"),
    (r"^The zone's caching level is", "appendix"),
    (r"^KVS for|approaching the|potentially shadowed by", "appendix"),
    # WAF
    (r"matches EVERY request", "waf-every"),
    (r"matches no (request|proxied domain)|ignores one", "waf-no-effect"),
    (r"\(extra charges apply\)", "decision"),
    (r"^Domain .*: WCU \d+ exceeds", "verdict"),
    (r"Cloudflare 'log' action", "waf-log"),
    (r"overflow rule\(s\) into|not referenced by any rule|approaching 100 per-region|backups of .* found", "appendix"),
    (r"^IP set .* addresses \(max", "waf-ip-set-size"),
)]


def route(message):
    return next((to for pattern, to in ROUTES if pattern.search(message)), "other")


# Cloudflare features that the converter doesn't read. Every other active one is in "features".
PROTECTION = {"Browser Check", "Challenge TTL", "Hotlink Protection", "Page Shield", "Security level"}
ORIGIN_CHOICE = {"Load Balancers", "SaaS Fallback Origin"}

# Type of the Cloudflare rule -> risk, for settings that were not converted
RULE_RISKS = {"origin": "wrong-origin", "cloud_connector": "wrong-origin", "redirect": "redirects", "rewrite": "redirects",
              "bulk_redirect": "redirects", "cache": "cache", "compression": "cache", "request_header": "headers",
              "response_header": "headers", "managed_transform": "headers", "custom_error": "error-pages",
              "config": "features"}


def nc_risk(row):
    """The risk that a setting without a conversion belongs to."""
    if row["uncached"]:
        return "uncached"
    if row["varies"]:
        return f"varies-{row['varies']}"
    if row["type"] == "response_header" and re.search(r"CORS|Access-Control-", row["reason"], re.I):
        return "cors"
    return RULE_RISKS.get(row["type"], "other")


class Risk:
    def __init__(self, key, severity, title, what, affected=(), check=None, fix=None):
        self.key, self.severity, self.title = key, severity, title
        self.what, self.affected, self.check, self.fix = what, affected, check, fix

    def render(self):
        blocks = [heading(4, self.title, f"risk-{self.key}"), para(self.what), *self.affected]
        for label, content in (("How to check", self.check), ("What to do", self.fix)):
            if content:
                first, *rest = content if isinstance(content, (list, tuple)) else [content]
                blocks += [para(Html(f"<strong>{label}.</strong> {inline(first)}")), *rest]
        return note({"data": "stop", "down": "stop", "protect": "act"}.get(self.severity, "info"), *blocks)


def see(anchor, text):
    return Html(f'<p><a href="#{anchor}">{inline(text)}</a></p>\n')


VARIES_CHECK = ("Request a URL under these paths twice through CloudFront, with two different values of the header or cookie, and "
                "compare the responses.")
VARIES_FIX = ("Add the header or cookie to the cache policy of the cache behaviors listed in the appendix. If the origin sends the same "
              "file for every value, you can ignore this.")


def _origins(beh, hostname):
    """{(origin, port, scheme, Host header)} that a cache behavior can send its requests to."""
    o = beh["origin"]
    found = set() if o.get("s3_origin") else {(o["domain"], o["port"], o["protocol"], o.get("host_header") or hostname)}
    for op in beh["viewer_request_ops"]:
        if op["type"] == "origin_override":     # an Origin Rule in the function; what it leaves out is inherited
            p = op["params"]
            port = p.get("origin_port") or o["port"]
            scheme = p.get("origin_protocol") or (("http" if port in (80, 8080) else "https") if p.get("origin_port") else o["protocol"])
            found.add((p.get("origin_host") or o["domain"], port, scheme, p.get("host_header") or hostname))
    return found


def _rule_list(rows, total):
    """The rules of settings that were not converted, with their domains."""
    rules = {}
    for r in rows:
        rules.setdefault(r["rule"], set()).update(r["hosts"])
    return [long_table(["Cloudflare rule", "Domains"], [[Data(r), rc.domain_cell(h, total)] for r, h in rules.items()], "rules"),
            see("cdn-not-converted", "Show the reasons and paths in the appendix")]


def _cdn(cdn):
    irs, s, total = cdn["domains"], cdn["summary"], len(cdn["domains"])
    host = lambda ir: ir["metadata"]["hostname"]
    found = {}
    for row in rc.nc_rows(cdn):
        found.setdefault(nc_risk(row), []).append(row)
    said = {}
    for w in dict.fromkeys(s.get("warnings", [])):
        said.setdefault(route(w), []).append(w)
    active = set(s.get("ignored_features", {}).get("active_abandoned", []))
    named = lambda key, word: [long_table([f"{word}"], [[Data(n)] for n in dict.fromkeys(
        re.search(r'"(.*?)"', w).group(1) for w in said[key])], "rules"), see("cdn-messages", "Show the messages in the appendix")]
    out = []
    add = lambda *a, **kw: out.append(Risk(*a, **kw))

    # ── data ──
    rows, origins = {}, {}
    for ir in irs:
        cached = ir["metadata"].get("cached_responses", {"behaviors": [], "rules": []})
        for r in cached["rules"]:
            rows.setdefault((r["rule"], tuple(r["paths"]), r["fixed_ttl"]), set()).add(host(ir))
        for b in ir["cache_behaviors"]:
            if b["path_pattern"] in cached["behaviors"]:
                for target in _origins(b, "<domain>"):
                    origins.setdefault(target, set()).add(host(ir))
    if rows:
        fixed = {"yes": "yes", "no": "no", "some": "on some paths"}
        table = [["Static files such as `.js`, `.css` and `.jpg`, by default" if rule is None else Data(rule),
                  "All other paths" if rule is None and "*" in paths else
                  Html("<br>".join(inline(Mono(p)) for p in paths)) if 0 < len(paths) <= 5 else names(paths)
                  if paths else "Requests that match its condition", fixed[ttl], rc.domain_cell(hosts, total)]
                 for (rule, paths, ttl), hosts in sorted(rows.items(), key=lambda i: i[0][0] is None)]
        targets = [[Mono(f"{name}:{port}"), Mono(f"{scheme}://{sent}"), rc.domain_cell(hosts, total)]
                   for (name, port, scheme, sent), hosts in sorted(origins.items())]
        add("set-cookie", "data", "CloudFront caches cookies and sends them to other visitors",
            "If a response with a `Set-Cookie` header is cached, CloudFront stores the cookie with it. Every visitor who gets the cached "
            "response also gets the cookie of the first visitor. If it is a session cookie, they are signed in as that visitor. Cloudflare "
            "does not do this: it leaves such a response out of the cache, or removes the cookie if the rule has a fixed edge TTL.",
            [long_table(["Cached by", "Paths", "Fixed edge TTL", "Domains"], table, "rules")],
            check=["Ask the origin directly. Through Cloudflare you may not see the cookie, because it can be removed there. Test a few URLs "
                   "of each row, also with the cookies of a signed-in user. Take `<origin>` and `<site>` from the table below, and put your own domain and path in. The command prints "
                   "the `HTTP` status line, and every cookie. Without an `HTTP` line, the test failed and says nothing about cookies.",
                   code("curl -sSk -o /dev/null -D - --connect-to '::<origin>' '<site>/<path>' \\\n"
                        "  | grep -iE '^(HTTP/|set-cookie:)'"),
                   long_table(["<origin>", "<site>", "Domains"], targets, "origins")],
            fix=["Do one of these at the origin before you change DNS:", items([
                "Do not set cookies on these responses. This is the best fix, a cached file needs none.",
                "Add `no-cache=\"Set-Cookie\"` to the header, for example `Cache-Control: max-age=600, no-cache=\"Set-Cookie\"`. CloudFront "
                "then caches the response without the cookie. It also works with a fixed edge TTL.",
                "Send `Cache-Control: no-store` or `private` for responses that must not be cached. This does **not** work for rules with a "
                "fixed edge TTL, because CloudFront caches those anyway."])])
    if "uncached" in found:
        add("uncached", "data", "Responses that a Cache Rule keeps out of the cache can be cached",
            "These rules turn caching off on Cloudflare and were not converted. CloudFront can then cache the responses and send one "
            "visitor's response to others.", _rule_list(found["uncached"], total),
            check="Request the URL twice through CloudFront before you change DNS. The header `x-cache: Hit from cloudfront` means it is cached.",
            fix="Send `Cache-Control: no-store` for these responses from the origin, or add a cache behavior with the `CachingDisabled` policy.")
    if "varies-user" in found:
        add("varies-user", "data", "Visitors can get a file that was made for someone else",
            "On Cloudflare these rules keep a separate copy per cookie or `Authorization` header. On some paths CloudFront can't apply "
            "this, so the first visitor's copy goes to everyone.", _rule_list(found["varies-user"], total), check=VARIES_CHECK, fix=VARIES_FIX)

    # ── down ──
    origins = {}
    for ir in irs:
        for b in ir["cache_behaviors"]:
            for name, port, scheme, _ in _origins(b, host(ir)):
                if scheme == "https":
                    origins.setdefault(f"{name}:{port}", set()).add(host(ir))
    if origins:
        add("origin-certificate", "down", "Visitors get a 502 error if the certificate of the origin is not from a public CA",
            "CloudFront checks the certificate of every https origin. It rejects self-signed, expired and Cloudflare Origin CA "
            "certificates, and those for another host name. Cloudflare accepts some of them, depending on the SSL mode.",
            [long_table(["Origin", "Domains"], [[Mono(o), rc.domain_cell(h, total)] for o, h in sorted(origins.items())], "origins")],
            check=["Look at the issuer, the end date and the names. One of the names must cover the domain or the origin.",
                   code("openssl s_client -connect <origin> -servername <domain> </dev/null 2>/dev/null \\\n"
                        "  | openssl x509 -noout -issuer -enddate -ext subjectAltName")],
            fix="Install a certificate from a public CA on the origin before you change DNS.")
    if "TLS Client Auth" in active:
        add("client-certificate", "down", "The origin can refuse CloudFront, because it expects Cloudflare's client certificate",
            "Authenticated Origin Pulls is on (`tls_client_auth`). Cloudflare shows a client certificate when it connects to your origin. "
            "CloudFront does not have this certificate. If your web server requires it, every request fails.",
            check="Look for `ssl_verify_client on` (nginx), `SSLVerifyClient require` (Apache) or a similar setting on the origin.",
            fix="Give CloudFront a client certificate of your own (origin mTLS) and let the origin accept it. The certificate must be in ACM in "
                "`us-east-1`. Or turn the check off and limit the origin to CloudFront with a secret header and the CloudFront prefix list.")
    if "wrong-origin" in found:
        add("wrong-origin", "down", "Some requests go to the wrong origin",
            "These rules send requests to another host on Cloudflare. They were not converted, so CloudFront sends the requests to the "
            "default origin of the domain. Visitors can get a 404 error or the wrong content.",
            _rule_list(found["wrong-origin"], total),
            check="Request a URL of each rule through CloudFront before you change DNS.",
            fix="Add the origin and a cache behavior for its path in the domain's `main.tf`. The appendix says why each rule was not converted.")
    if "cors" in found or "cors" in said:
        add("cors", "down", "Browsers can block requests from other sites, because CORS headers are missing",
            "These rules add `Access-Control-*` headers on Cloudflare. Without them, a page on another domain can't read the response, and "
            "its scripts, fonts or API calls fail.",
            (_rule_list(found["cors"], total) if "cors" in found else []) + ([items([Data(w) for w in said["cors"]])] if "cors" in said else []),
            check="Open a page that uses these resources from another domain, and look for CORS errors in the browser console.",
            fix="Send the headers from the origin, or add them to the response headers policy. A credentialed request needs the exact "
                "origin in `Access-Control-Allow-Origin`, not `*`.")
    if "redirects" in found:
        add("redirects", "down", "Some redirects or URL rewrites are missing",
            "These rules were not converted. Their old URLs can end in a 404 error.", _rule_list(found["redirects"], total),
            fix="Add the redirect or rewrite at the origin or in the CloudFront Function of the domain.")
    left_out = rc.excluded_domains(cdn)
    if left_out:
        add("excluded", "down", "Some proxied domains have no distribution",
            "Nothing was generated for these domains. They stay on Cloudflare. If you leave Cloudflare, they lose their CDN and firewall.",
            [long_table(["Domain", "DNS record", "Reason"], [[Data(h), Mono(o), r] for h, o, r in left_out], "domains")],
            fix="If the origin is an IP address, give it a host name first. Then run the backup and the conversion again.")
    if "ssl-mode" in said:
        add("ssl-mode", "down", "CloudFront may connect to the origin with the wrong protocol", " ".join(said["ssl-mode"]),
            check="Open **SSL/TLS** in the Cloudflare dashboard and look at the encryption mode.",
            fix="If the mode is Flexible or Off, run the new backup script and convert again. Otherwise there is nothing to do.")
    if "s3-cookies" in said:
        add("s3-cookies", "down", "Some requests reach their origin without cookies and without `Authorization`",
            "CloudFront leaves both out for a cache behavior with an S3 origin. These rules send some of its requests to another host.",
            [items(said["s3-cookies"])], fix="Test these paths while signed in. Use paths that don't overlap if they need cookies.")
    lost = sorted(active & ORIGIN_CHOICE)
    if lost:
        add("origin-features", "down", "Cloudflare chooses the origin in a way that CloudFront doesn't know",
            "These features are on in your zone and were not converted. Check which origin each domain uses now.", [items([Data(x) for x in lost])],
            fix="Use an Application Load Balancer, a CloudFront origin group or Route 53 health checks instead.")

    # ── protect ──
    lost = sorted(active & PROTECTION)
    if lost:
        add("features-protection", "protect", "Some Cloudflare protection features are not converted",
            "These features are on in your zone. The converter does not read them, so AWS gets nothing for them.", [items([Data(x) for x in lost])],
            fix="Look at the AWS WAF managed rules: Bot Control for browser checks, Challenge and CAPTCHA for the security level.")

    # ── differ ──
    if "varies-variant" in found:
        add("varies-variant", "differ", "Visitors can get the wrong version of a file",
            "On Cloudflare these rules keep a separate copy per header value, for example per language. On some paths CloudFront can't "
            "apply this, so everyone gets the version of the first visitor. If one of the headers identifies a visitor, this is as serious "
            "as the risks at the top.", _rule_list(found["varies-variant"], total), check=VARIES_CHECK, fix=VARIES_FIX)
    if "cache" in found:
        add("cache", "differ", "Some cache settings don't apply on every path",
            "The edge TTL, the cache key or compression of these rules is missing on some or all of their paths. The defaults apply there: "
            "CloudFront follows the origin's `Cache-Control`. Files can stay in the cache for a longer or shorter time than on Cloudflare.",
            _rule_list(found["cache"], total),
            fix="Send `Cache-Control` from the origin for these paths. You can also change the Cloudflare rules so that one path contains the "
                "other, and convert again.")
    if "headers" in found:
        add("headers", "differ", "Some headers are not added or changed",
            "These header rules were not converted. This matters if your application or a search engine reads the header.",
            _rule_list(found["headers"], total), fix="Set the header at the origin, or in the CloudFront Function of the domain.")
    # A setting that is missing on some paths is already in "cache" or another risk above.
    lossy = {k: v for k, v in rc.lossy_groups(cdn).items() if "is set on some of the cache behaviors" not in k}
    if lossy:
        add("lossy", "differ", "Some converted settings have a known gap", "They are deployed, with these differences:",
            [items([f"{reason} Rules: {', '.join(_plain(r) for r in sorted(rules)[:6])}{' and others' if len(rules) > 6 else ''}."
                    for reason, (rules, _) in lossy.items()]), see("cdn-lossy", "Show all rules and domains in the appendix")],
            fix="Nothing, if you accept them. Otherwise set the header at the origin.")
    if "rewritten" in said:
        add("rewritten", "differ", "Rewritten requests keep the cache settings of their original path",
            "CloudFront chooses the cache behavior before a rewrite. Cloudflare's Cache Rules look at the new path.",
            named("rewritten", "Rewrite rule"), fix="If the settings of the new path matter, add a Cache Rule for the original path and convert again.")
    if "case" in said:
        add("case", "differ", "Some path rules match other requests than on Cloudflare",
            "A CloudFront path pattern is case-sensitive and does not look at the query string.", named("case", "Rule"),
            check="Look in your logs for these paths in upper case.",
            fix="If there are none, do nothing. Otherwise use lower-case links, or redirect the other spelling at the origin.")
    if "error-pages" in found:
        add("error-pages", "differ", "Some custom error pages are missing", "Visitors get the default error page of CloudFront or AWS WAF.",
            _rule_list(found["error-pages"], total),
            fix="Put the page on an origin and refer to it in `custom_error_response`. For responses that AWS WAF blocks, use a WAF custom response.")
    lost = sorted(active - PROTECTION - ORIGIN_CHOICE - {"TLS Client Auth"})
    if lost or "features" in found:
        add("features", "differ", "Other Cloudflare features without a conversion",
            "They are on in your zone or in a Configuration Rule. CloudFront gets nothing for them.",
            ([items([Data(x) for x in lost])] if lost else []) + (_rule_list(found["features"], total) if "features" in found else []),
            fix="Go through the list and decide which ones you still need.")
    if s.get("rules_without_domain"):
        add("without-domain", "differ", "Some rules apply to none of the converted domains",
            "They are on in Cloudflare, but nothing was generated for them.",
            [items([Data(r["rule"]) for r in s["rules_without_domain"]]) if len(s["rules_without_domain"]) <= 6
             else para(f"{len(s['rules_without_domain'])} rules."), see("cdn-without-domain", "Show their expressions in the appendix")],
            fix="Check for a typing error in the host name, a deleted DNS record or a record that is not proxied.")
    if "bulk-unread" in said:
        add("bulk-unread", "differ", "Bulk redirect lists that were off can be on", " ".join(said["bulk-unread"]),
            fix="Compare the lists with **Rules > Settings > Bulk Redirects** in the Cloudflare dashboard.")
    if "min-tls" in said:
        add("min-tls", "differ", "The minimum TLS version changes", "CloudFront uses TLS 1.2 as the minimum for every domain.",
            [items(said["min-tls"])], fix="Check if old clients still connect with TLS 1.0 or 1.1.")
    if any(True for ir in irs for b in ir["cache_behaviors"] if b.get("shadowed")):
        add("shadowed", "differ", "Some cache behaviors may never match",
            "CloudFront uses the first behavior whose path matches. A broader path earlier in the list can hide the others.",
            [see("cdn-shadowed", "Show them in the appendix")], fix="Change the order in `main.tf` if the narrower path should win.")
    unknown = s.get("ignored_features", {}).get("unknown_active", [])
    if "other" in found or "other" in said or unknown:
        add("other", "differ", "Other messages to check", "The report has no explanation for these. Read them before you deploy.",
            ([items(said["other"])] if "other" in said else [])
            + ([para("Backup files with settings that the converter does not know:"), items([Data(x) for x in unknown])] if unknown else [])
            + (_rule_list(found["other"], total) if "other" in found else []))
    return out


def _plain(rule):
    return str(rule).replace("`", "'").replace("**", "")


EXCEPTIONS = ("skip", "allow", "whitelist", "bypass")


def _waf(waf):
    out = []
    add = lambda *a, **kw: out.append(Risk(*a, **kw))
    said = {}
    for w in rw.match_warnings(waf) + rw.warnings(waf):
        said.setdefault(route(w), []).append(w)
    said = {k: list(dict.fromkeys(v)) for k, v in said.items()}
    missing = [(label, r) for label, r in rw.rules(waf) if r.get("convertibility") == "no"]
    exceptions = [x for x in missing if str(x[1].get("action", "")).lower() in EXCEPTIONS]
    table = lambda rows: [long_table(["Rule", "Type", "Action"], [[Data(r.get("name", "")), label, Data(r.get("action", ""))]
                                                                 for label, r in rows], "rules"),
                          see("waf-not-converted", "Show the reasons and the closest AWS option in the appendix")]
    if "waf-every" in said:
        add("waf-every", "down", "A WAF rule matches every request",
            "A list that is missing from the backup is replaced by a placeholder that never matches. Under `not`, the rule then matches "
            "everything. **A block rule stops all traffic.**", [long_table(["Problem"], [[Data(w)] for w in said["waf-every"]], "problems")],
            fix="Add the list to the backup and run the conversion again. Do not deploy before.")
    if exceptions:
        add("waf-exceptions", "down", "WAF exceptions are missing",
            "These rules let requests through on Cloudflare. They were not converted, so other rules can block these requests.", table(exceptions),
            fix="Create the exceptions by hand before you turn on blocking.")
    others = [x for x in missing if x not in exceptions]
    if others:
        n = Counter(label for label, _ in others)
        add("waf-missing", "protect", "WAF rules are missing: " + ", ".join(
            f"{c} {label.lower()}" for label, c in n.items()),
            "These rules stop requests on Cloudflare. AWS WAF gets nothing for them.", table(others),
            fix="Decide for each rule if you still need it. The appendix names the closest AWS option.")
    partial = [(label, r) for label, r in rw.rules(waf) if r.get("convertibility") == "partial"]
    if partial:
        add("waf-partial", "protect", "WAF rules match other traffic than on Cloudflare",
            "AWS WAF has no match for some fields. The converter removed them and kept the rest of the rule. It can now block too much or too little.",
            [long_table(["Rule", "Type", "Action", "Removed"], [[Data(r.get("name", "")), label, Data(r.get("action", "")),
                                                               Mono(r.get("non_convertible_reason", ""))] for label, r in partial], "rules"),
             see("waf-partial", "Show the expressions and how a removed term changes a rule")],
            check="Compare the expression with the removed term.", fix="Change or delete the rule in the template if the result is wrong.")
    if "waf-no-effect" in said:
        add("waf-no-effect", "protect", "Converted WAF rules do not work as intended", "They match no requests, or a part of the rule has no effect.",
            [long_table(["Problem"], [[Data(w)] for w in said["waf-no-effect"]], "problems")],
            fix="A list is missing from the backup, or the host name is not a proxied domain. Fix the cause and run the conversion again.")
    if "waf-ip-set-size" in said:
        add("waf-ip-set-size", "down", "An IP list is too long for AWS WAF", "AWS rejects an IP set with more than 10,000 addresses.",
            [items([Data(w) for w in said["waf-ip-set-size"]])], fix="Merge addresses into larger CIDR ranges, or split the list.")
    if rw.has_differences(waf):
        add("waf-differences", "differ", "Some converted WAF rules have small differences", "They work, but not in every rare case as on Cloudflare.",
            [see("waf-differences", "Show them in the appendix")])
    if "waf-log" in said:
        add("waf-log", "differ", "Rules with the action Log need AWS WAF logging", "AWS WAF only counts their matches. Without logging you don't see "
            "which requests matched.", [items([Data(w) for w in said["waf-log"]])],
            fix="Turn on logging for the WebACL after the deployment.")
    if "other" in said:
        add("waf-other", "differ", "Other WAF messages to check", "The report has no explanation for these. Read them before you deploy.",
            [items([Data(w) for w in said["other"]])])
    return out


def find(waf, cdn):
    """All risks of this configuration, the worst first."""
    found = (_cdn(cdn) if cdn and not rc.failure(cdn) else []) + (_waf(waf) if waf and not rw.failure(waf) else [])
    order = [key for key, _ in SEVERITIES]
    return sorted(found, key=lambda r: order.index(r.severity))


def section(risks):
    out = []
    for key, title in SEVERITIES:
        here = [r for r in risks if r.severity == key]
        if here:
            out += [heading(3, title, f"risks-{key}")] + [r.render() for r in here]
    return out


def overview(risks):
    """The list under the verdict."""
    out = []
    for key, title in SEVERITIES:
        here = [r for r in risks if r.severity == key]
        if here:
            links = [Html(f'<a href="#risk-{r.key}">{inline(r.title)}</a>') for r in here]
            out.append(details(f"{title}: {len(here)}", items(links)) if key == "differ" else
                       Html(para(f"**{title}: {len(here)}**") + items(links)))
    return out


def decisions(waf, cdn):
    out = []
    if cdn and not rc.failure(cdn):
        out += rc.default_caching(cdn["domains"])
        cost = [w for w in dict.fromkeys(cdn["summary"].get("warnings", [])) if route(w) == "decision"]
        if cost:
            out += [heading(3, "Does the function have to run on every path?", "decide-functions")] + [para(w) for w in cost]
    if waf and not rw.failure(waf):
        out += [heading(3, "When do you turn on the managed WAF rules?", "decide-managed"),
                para("The AWS managed rules, the Anti-DDoS rules and `always-on-challenge` only count at first. They block nothing until you "
                     "change them. Your own converted rules work from the start. Watch the logs for one to two weeks after the deployment, "
                     "then turn them on."), see("after", "Show the steps")]
        over = waf["meta"].get("webacls_over_free_tier", {})
        if over:
            out += [heading(3, "Do you accept the extra WAF charge?", "decide-wcu"),
                    para("AWS charges extra for a WebACL above 1,500 WCU until January 31, 2027. This applies to "
                         + names_inline(over) + ". Fewer or simpler rules reduce the WCU.")]
    return out


def names_inline(over):
    shown = [f"`{n}` ({w:,} WCU)" for n, w in over.items()]
    return ", ".join(shown[:5]) + (f" and {len(shown) - 5} more" if len(shown) > 5 else "")

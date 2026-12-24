[中文](./limitations_CN.md)

# Limitations and Caveats

> **Authoritative conversion boundary:** [docs/conversion-policy.md](./conversion-policy.md) is the
> spec for what converts (EXACT / LOSSY) vs what is reported `NON_CONVERTIBLE`, and which Cloudflare
> features are not read at all. This page describes the user-facing caveats; the policy doc governs.

## CDN Pipeline — What Gets Converted

The CDN pipeline converts these Cloudflare rule types to CloudFront equivalents:

| Rule Type | CloudFront Equivalent |
|-----------|----------------------|
| Redirect Rules | CloudFront Functions (viewer-request) |
| URL Rewrite Rules | CloudFront Functions (viewer-request) |
| Configuration Rules | Minimum TLS version, and the protocol to the origin (from the SSL mode) |
| Origin Rules | CloudFront Functions (`updateRequestOrigin`) or independent cache behaviors |
| Bulk Redirects | KVS + CloudFront Functions |
| Request Header Transform | CloudFront Functions + Origin Request Policy |
| Cache Rules (TTL / cache key) | Cache policies on cache behaviors |
| Cache Rules (conditional "Bypass cache") | Viewer-request CloudFront Function that forces a cache miss for matching requests (see below); unconditional bypass → a custom cache policy with CachingDisabled semantics (all TTLs 0, no cache-key inputs) |
| Cloud Connector Rules | Independent cache behaviors with separate origins |
| Custom Error Rules | CloudFront custom error responses |
| Response Header Transform | Response Headers Policy + CloudFront Functions (viewer-response) |
| Compression Rules | Cache policy `enable_gzip` / `enable_brotli` |

### Default caching by file extension

Without a Cache Rule, Cloudflare caches files with certain extensions (`.js`, `.css`, `.jpg` and about 50 others) for two hours when the origin sends no `Cache-Control`. It doesn't cache HTML or API responses. CloudFront has no such rule, so the tool puts the check into the viewer-request function of the cache behaviors where no Cache Rule decides.

A function call costs $0.10 per million requests. You don't need the check if your origin sends the right `Cache-Control` for static files, pages and API responses. To turn it off for a domain, set the Terraform variable `cloudflare_default_caching` to `false`. Behaviors that had the function only for this check then have no function, and CloudFront follows the origin's `Cache-Control`. `migration-report.html` lists the domains where this saves a function.

Cloudflare doesn't cache such a file if the response sets a cookie. CloudFront does, and sends the same cookie to every visitor. The same happens to any response that a Cache Rule with `cache: true` makes cacheable without setting an edge TTL. If the Cache Rule sets an edge TTL, Cloudflare removes the cookie before it caches the response. CloudFront keeps it.

The tool doesn't remove cookies. `migration-report.html` lists the rules, paths and domains to check. Fix it at the origin before you change DNS:

- Don't set cookies on these responses.
- Or add `no-cache="Set-Cookie"` to the header, for example `Cache-Control: max-age=600, no-cache="Set-Cookie"`. CloudFront then caches the response without the cookie. This also works if the rule sets an edge TTL.
- Or send `Cache-Control: no-store` or `private`, so the response isn't cached. This doesn't work if the rule sets an edge TTL.

### Cache key and `Authorization`

Headers, cookies, language, country and device type in a Cloudflare cache key go into the CloudFront cache key. For the language, and for cookies and headers with `check_presence` or `contains`, Cloudflare groups the values. CloudFront keeps a copy per full value, so its hit rate is lower. The report names these rules.

`cache: true` in a Cloudflare Cache Rule also applies to requests with an `Authorization` header. Cloudflare then looks at the response before it shares a copy. A function can't see the response, so the tool adds `Authorization` to the cache key there. Visitors never get each other's files, but each value has its own copy.

### Protocols

Viewers always get a redirect from `http://` to `https://`, also if the Cloudflare zone allowed `http://`. CloudFront redirects before a function runs. A rule that needs an `http://` request, such as a redirect of `http://example.com/promo` to another site, is reported as non-convertible.

The Cloudflare SSL mode decides how CloudFront connects to the origin: http for Off and Flexible, https for the other modes. Backups made before 2026-12-24 don't contain the mode. The tool then uses https and says so in the report.

CloudFront always checks the certificate of an https origin. Cloudflare in Full mode doesn't. A self-signed, expired or Cloudflare Origin CA certificate, or one for another host name, gives visitors a 502 error. Install a certificate from a public CA first.

### Bulk redirects

The tool converts the lists that an enabled bulk redirect rule uses. Items with `subpath_matching` and items for `http://` only are reported and not converted. Backups made before 2026-12-24 don't contain the rules. The tool then converts all lists and says so in the report.

### Response headers

Removing a response header, or setting it to a fixed value, goes into the Response Headers Policy if the rule applies to all requests or to paths. The policy also works on error responses. Other rules (a condition on a header or cookie, a dynamic value, a CORS header) go into the viewer-response function. CloudFront doesn't run this function when the origin answers with 400 or higher, so the header stays as the origin sent it. The report marks these rules. The security headers (HSTS, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy`, `X-XSS-Protection`) with a fixed value are the exception: on a condition that isn't a path, they are reported and not converted.

- Removing `Server` or `Date`: CloudFront hides the origin's value and adds its own.
- Setting `Set-Cookie`: the value must be fixed text in the form `name=value; Path=/`. It replaces all cookies of the response.
- An account can have 20 custom response headers policies by default, and a policy can have 10 custom headers. The run warns when the output needs more.

### Conditional cache bypass

CloudFront has no request-time "skip the cache" switch. The cache policy on a behavior fixes the cache decision, and CloudFront selects behaviors only by path, never by cookie, header or query. A Cloudflare Cache Rule can bypass the cache on a condition, e.g. when a `wordpress_logged_in` cookie is present, or on `?test=true`. To convert such a rule, the tool emits a viewer-request CloudFront Function. For matching requests, the function injects a header (`x-cf-cache-bypass`) whose value is unique per request, and that header is part of the cache key. Each matching request then gets a unique cache key, so it always misses and is always fetched from origin. This is a forced **miss**, not a true skip: the response is still stored, under a one-time key that's never reused. The effect for the viewer is identical.

A bypass condition can use any field the converter can evaluate at the edge: the cookie string (`http.cookie`), query / user-agent / path substrings, method, referer, and the geo/device `CloudFront-Viewer-*` fields. For a named cookie, header or query arg, it can check whether it exists (`len(http.request.cookies["name"]) > 0`), the first value (`http.request.cookies["name"][0] eq "v"`) or any of the values (`any(http.request.cookies["name"][*] eq "v")`). The bypass condition runs through the same CFF condition renderer as every other rule type, so whatever converts elsewhere converts here too.

Caveats:
- An index other than `[0]`, `all(...)`, and `any(...)` around several comparisons are **not** converted. The tool reports them as non-convertible and does not guess.
- The bypass costs a CFF invocation on the behaviors it runs on. Because it writes into the cache key, matching requests also produce one-time cache entries. These are harmless: they're never re-served and age out.

### Origin forwarding & Host override

Cloudflare forwards the full request to origin. CloudFront strips everything not in the cache key unless an **origin request policy (ORP)** forwards it. The tool chooses each behavior's ORP by the priority below. The choice is all-or-nothing per domain, so a behavior never ends up under-forwarded relative to its CFF:

1. **S3 + OAC origin → no ORP, or one that forwards only `CloudFront-*` headers.** OAC signs the request (SigV4), and forwarding the viewer Host breaks the signature (403). CloudFront sets Host to the bucket domain itself. If a function reads a header such as `CloudFront-Viewer-Country`, a separate ORP forwards just that header. If an Origin Rule sends a path such as `/api/*` to a host that isn't S3, the behavior for that path gets this host as its origin and points 2 and 3 apply to it. A rule that does so on another condition, e.g. the method, is reported as non-convertible.
2. **Any behavior in the domain needs CloudFront native headers** (`CloudFront-Viewer-Country`, device flags, etc., because some rule reads them) → a **custom ORP** (`allViewerAndWhitelistCloudFront`) is attached to **every** non-S3 behavior of that domain. It forwards all viewer headers (including Host) **plus** the CloudFront-* native headers, so a CFF that reads a native header sees it on whichever behavior it runs on.
3. **Otherwise → managed AllViewer.** It forwards all viewer headers (including Host), which matches Cloudflare's default.

A **Host override** (Cloudflare Origin Rule) does **not** change this choice. The CFF sets the origin Host via `cf.updateRequestOrigin({hostHeader})`, and that explicit value wins over whatever Host the ORP forwards (verified live). A rule that changes only the origin's name keeps the viewer's Host, as on Cloudflare. So a behavior can need native headers (→ custom ORP, which also forwards Host) and override the Host at the same time, with no conflict. There is no "Host override → drop the viewer Host" ORP. The old `AllViewerExceptHostHeader` choice was removed: it stranded non-matching requests and bought nothing, since `hostHeader` already wins.

## CDN Pipeline — What Does NOT Get Converted

### Rule types not processed

| Item | Reason | Alternative |
|------|--------|-------------|
| Page Rules (legacy) | Deprecated by Cloudflare. Migrate to modern rule types first, then use this tool. | Cloudflare migration guide |
| Snippets | JavaScript code running on Cloudflare's V8 runtime. While Snippets cannot use storage bindings (KV, D1, R2, DO), they can use `fetch()` (subrequests), `HTMLRewriter`, and `request.body`. None of these are available in CloudFront Functions. Snippets that only manipulate headers, URLs, and cookies are theoretically convertible, but Cloudflare's declarative rule types (Redirect Rules, Transform Rules, etc.) already cover these use cases, and this tool does convert those. Snippets that use `fetch()`, `HTMLRewriter`, or body access require Lambda@Edge. | Evaluate each Snippet individually. Simple header/URL logic → CloudFront Functions. `fetch()` or `HTMLRewriter` → Lambda@Edge. `request.cf.botManagement` → AWS WAF Bot Control. |
| Workers | TypeScript/JavaScript with full Cloudflare platform bindings (KV, Durable Objects, R2, D1, Queues, etc.). Arbitrary business logic that requires understanding intent to rewrite. | Lambda@Edge for request/response processing. Complex Workers may need standalone Lambda behind CloudFront, or a full application rewrite. |
| URL Normalization | CloudFront has no such setting. It normalizes the path on its own when it selects a cache behavior. | WAF rules get text transformations instead, see [URL path normalization in WAF rules](#url-path-normalization-in-waf-rules) |
| Managed Transforms (except True-Client-IP, the removal of `X-Powered-By` and security headers) | Cloudflare-specific features. | CloudFront native equivalents where available |
| Trace | Cloudflare-specific testing feature. | CloudWatch Logs, CloudFront real-time logs |

### Settings within convertible rule types that cannot be mapped

| Setting | Rule Type | Reason | Alternative |
|---------|-----------|--------|-------------|
| `ip.src` / `ip.src in` conditions | Cache Rules, Compression Rules | CloudFront Functions cannot control cache or compression decisions | AWS WAF IP-based rules |
| `ip.src in $list_name` with CIDR entries | All rule types | CFF `event.viewer.ip` is a single IP; cannot perform CIDR matching | AWS WAF IP set with Count action + custom header (see WAF + Custom Header Pattern in `migration-report.html`) |
| `serve_stale` (SWR/SIE) | Cache Rules | No CloudFront cache policy equivalent | Origin `Cache-Control: stale-while-revalidate` (limited) |
| `origin_error_page_passthru` | Cache Rules | Requires Lambda@Edge to intercept origin errors | Lambda@Edge origin-response |
| Custom error with **any** inline content (`content`) | Custom Error Rules | CloudFront's native `custom_error_response` has no inline body; the tool no longer generates a CFF+KVS inline page (that path was retired) | Host the error page as a static file on an origin + `response_page_path` |
| Custom error with unsupported status code | Custom Error Rules | CloudFront only supports: 400, 403, 404, 405, 414, 416, 500–504 | Lambda@Edge origin-response |
| Custom error with dynamic headers/logic | Custom Error Rules | CFF and L@E viewer-response do not execute on 4xx+ responses | Lambda@Edge origin-response |
| `browser_check` | Configuration | No CloudFront equivalent | AWS WAF Bot Control |
| `minify` (HTML/CSS/JS) | Configuration | Not supported natively in CloudFront | Origin-side minification |
| `rocket_loader` | Configuration | Cloudflare-specific JS optimization | N/A |
| `hotlink_protection` | Configuration | Requires custom referer-checking logic | CloudFront Function (viewer-request) |
| Device detection headers (UA regex) | Request Header Transform | CloudFront provides native device detection | Origin Request Policy with `CloudFront-Is-*-Viewer` headers |
| Dynamic values with non-mappable CF variables | Request/Response Header Transform | CloudFront Functions cannot evaluate all Cloudflare expressions | Manual review |
| Cloud Connector with non-path expressions | Cloud Connector | CloudFront cache behaviors only match on path patterns | Manual origin configuration |
| Disallowed/read-only response headers | Response Header Transform | CloudFront restricts modification of certain headers (`Via`, `X-Amz-Cf-*`, etc.) | N/A |

### CORS with `credentials: true` and wildcard origin — NON_CONVERTIBLE

A Cloudflare rule that sets `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` is **not converted**. The whole rule is reported `NON_CONVERTIBLE`.

The WHATWG Fetch (CORS) standard forbids the combination: a browser rejects a credentialed response whose `Access-Control-Allow-Origin` is `*`. CloudFront's Response Headers Policy does not itself reject the pair, the browser does. But emitting it would ship a response no browser accepts for a credentialed request. There is no faithful CloudFront equivalent, so the tool lists the rule in the conversion report instead of guessing. Fix it at the source: set specific allowed origins (not `*`), or serve the correct per-origin CORS response from your origin.

Earlier builds attempted a TLD-wildcard workaround (replacing `*` with `*.com`, `*.net`, … ~60 TLDs). That workaround has been removed. It silently changed CORS semantics and was not a faithful conversion.

### CloudFront Function size limit

CloudFront Functions have a **hard** 10 KB size limit (not raisable via Service Quotas or AWS Support). The tool uses only CloudFront Functions for viewer events. It never falls back to Lambda@Edge for viewer-request/response, because L@E adds latency and per-request cost and changes the execution model.

When a domain's `viewer_request.js` or `viewer_response.js` exceeds 10 KB, the tool minifies it. If it still exceeds the limit, the **whole domain** is reported `SIZE_EXCEEDED` for human intervention, because a CFF can't be partially deployed and request/response are one logical unit. The tool does not silently drop operations or migrate them to Lambda@Edge. You can simplify or split the Cloudflare rules for that host, or drop rules that can't fit. `origin_override` always stays in the CFF as `cf.updateRequestOrigin`. The tool generates no Lambda@Edge functions.

### CloudFront quota limits

Quotas are labeled **soft** (raisable) or **hard** (must redesign). Soft quotas are raised via Service Quotas. The conversion report states which for each warning, so you don't file a request for an unraisable limit.

| Resource | Limit | Soft/Hard | What happens when exceeded |
|----------|-------|-----------|---------------------------|
| CloudFront Functions per account | 100 | Soft | Content-hash dedup shares identical CFF across domains (e.g., 54 domains → 5 CFF). Checked post-dedup; warning in conversion report if still exceeded. |
| Distributions per account | 500 | Soft | Warning (one distribution per proxied host) |
| KeyValueStores per account | 200 | Soft | Domains with identical KVS data share one store. Warning if still exceeded after dedup |
| Cache behaviors per distribution | 75 | Soft | Validation error + warning. Raise via Service Quotas or reduce Cloudflare rules |
| Custom cache/ORP/RHP policies per account | 20 each | Soft | Warning |
| Cache policy headers / cookies / query strings (whitelist) | 10 each | Soft | Validation error + warning. The config won't deploy until raised via Service Quotas |
| Origin request policy headers | 10 | Soft | Warning |
| Combined query/header/cookie **name length** per policy | 1024 | Hard | Warning (cannot be raised) |
| CloudFront Function size | 10 KB | Hard | Domain reported `SIZE_EXCEEDED` (see above) |

### Cloudflare match fields with no CloudFront equivalent

| Field | Reason |
|-------|--------|
| `cf.edge.server_port`, `cf.zone.name`, `cf.metal.id`, `cf.ray_id` | Cloudflare-specific internal fields |
| `cf.tls_client_auth.*` | mTLS certificate fields not available in CloudFront Functions |
| `ip.src.subdivision_2_iso_code` | CloudFront only provides first-level subdivision |
| `http.request.timestamp.sec/msec` | Use `Date.now()` in CloudFront Functions instead |

### Regex limitations

CloudFront path patterns only support the `*` and `?` wildcards, with no regex. When a Cloudflare rule uses a regex/complex path expression that cannot be mapped to a single wildcard pattern:

- **Cache Rules** (TTL / cache-key settings): a cache setting is applied to a specific behavior's cache policy, so its scope must be expressible as that behavior's path pattern. A scope that isn't (regex, a multi-field AND, a negated path) is recorded and reported as **non-convertible**.
- **Other rule types** (redirect, rewrite, header transform, cache **bypass**): these run in a CloudFront Function, which evaluates the full condition per request. They land on the default `"*"` behavior, with the condition rendered into the CFF JS (`request.uri`-based matching). A regex/complex path still works, it just isn't a separate cache behavior.

CloudFront chooses the cache behavior by the path from before a rewrite. Cloudflare's Cache Rules see the path from after it. The report names the rewrite rules whose new path belongs to another cache behavior. Response header rules follow the new path, as on Cloudflare: if a rewrite is involved, they run in the viewer-response function.

### What happens to non-convertible items

Non-convertible items are **not silently dropped**. The pipeline:
1. Records each one in the IR with a `reason` string
2. Lists them in `migration-report.html`, grouped by rule and reason, with the affected domains

## WAF Pipeline — What Does NOT Get Converted

| Item | Reason | Alternative |
|------|--------|-------------|
| Cloudflare Managed Rules (OWASP, etc.) | Use AWS WAF's own managed rule groups | AWS Managed Rules for WAF |
| Cloudflare Managed **Lists** (`$cf.*`) | Cloudflare-curated IP intelligence, not exportable | AWS managed rule groups (see below) |
| API Abuse Detection | Cloudflare-specific ML feature | AWS WAF Bot Control + custom rules |
| SaaS / mTLS configurations | Fundamentally different architecture | Manual design required |

### Partly converted rules

AWS WAF has no match for some Cloudflare fields: `cf.bot_management.*` (except `ja3_hash` and `ja4`), `cf.waf.score`, the `$cf.*` managed lists and others. The converter removes the terms that use them and keeps the rest of the rule. The report lists such a rule as partly converted, together with the removed fields.

A rule that lost a term matches different requests than it did on Cloudflare. For example:

```
http.host eq "shop.example.com" and cf.bot_management.score lt 30
```

On Cloudflare this blocks likely bots. The converted rule is `http.host eq "shop.example.com"`, and with a `block` action it blocks everyone on that host. **Review every partly converted rule before you deploy.**

`X` is the removed term. Inside an `and`, the converter removes the whole bracket that contains `X`.

| Cloudflare expression | What the AWS rule matches |
|---|---|
| `A and X` | More: it becomes `A` |
| `A or X` | Less: it becomes `A` |
| `not (A and X)` | Less: it becomes `not A` |
| `not (A or X)` | More: it becomes `not A` |
| `B and (any bracket with X)` | More: it becomes `B` |
| `not (B and (any bracket with X))` | Less: it becomes `not B` |
| A rate limiting rule with only `X` | More: it counts requests from every IP address |
| A custom rule with only `X` | The rule is not generated |

What that means depends on the action:

| Action | If the rule matches more | If the rule matches less |
|---|---|---|
| Block or challenge | Legitimate requests are blocked or challenged | Some requests are no longer stopped |
| Skip or allow | More requests bypass later rules | Exempted requests reach later rules and may be blocked |
| Rate limit | More requests count, so clients reach the limit sooner | Fewer requests count, so clients reach it later |
| Log | More requests are recorded, traffic is unaffected | Fewer requests are recorded |

One exception: in a set of countries, the converter removes only the codes `T1` (Tor) and `XX` (unknown), because AWS WAF has no country code for them. The rest of the set stays. The report lists these rules under "Converted rules with small differences".

### Rules that are left out completely

Removing terms is limited to fields that AWS cannot match. In these cases the whole rule is left out and listed in the report:

- The rule uses `http.request.full_uri`. On Cloudflare it includes the host and the query string, and AWS WAF has no field for that.
- The rule uses a field, operator or function that the converter does not know. The request body fields (`http.request.body.*`) belong here.
- The expression cannot be parsed, or the action has no AWS equivalent.
- The rate limit counts in a way AWS cannot reproduce (see [Rate-limit semantics that change](#rate-limit-semantics-that-change)).

### URL path normalization in WAF rules

By default Cloudflare normalizes the path before it evaluates rules. AWS WAF sees the path almost as the client sent it, so a rule for `/admin` would miss `/%61dmin`. The converter reads `URL-Normalization.txt` from the backup and adds the matching text transformations to path conditions. Conditions on `raw.http.request.uri.path` stay raw. Some unusual paths still give a different result:

- Cloudflare decodes only letters, digits and `- . _ ~`. AWS WAF decodes every encoded character.
- AWS WAF merges repeated slashes. The Cloudflare setting `rfc3986` does not.
- AWS WAF drops the slash at the end of a path that finishes with `/.` or `/..`.
- `url_decode(..., "r")` decodes repeatedly on Cloudflare and once on AWS.
- A value that needs a literal `%`, `+` or `//` is compared with less normalization or none. The report names those rules.

### Cloudflare Managed Lists (`$cf.*`)

Cloudflare provides five **Managed IP Lists**. They are curated IP threat-intelligence feeds that you reference in expressions like `ip.src in $cf.open_proxies`. They are Enterprise-only, Cloudflare-maintained, and **cannot be exported**, so there is no way to recreate them as an AWS IP set. A rule condition that uses one is therefore non-convertible:

| Cloudflare managed list | Closest AWS equivalent |
|--------------------------|------------------------|
| `$cf.open_proxies` | Amazon IP reputation list / Anonymous IP list managed rule group |
| `$cf.anonymizer` | Anonymous IP list managed rule group |
| `$cf.vpn` | Anonymous IP list managed rule group |
| `$cf.malware` | Amazon IP reputation list managed rule group |
| `$cf.botnetcc` | Amazon IP reputation list managed rule group |

How the tool handles a rule that references one:

- The managed-list condition is **dropped** from that rule and recorded in the conversion report with the AWS equivalent above. It is not silently kept as an empty or literal match.
- If the managed list was **one branch** of the rule (e.g. `... and ip.src in $cf.vpn`), the rest of the rule still converts (the branch is removed, see [Partly converted rules](#partly-converted-rules)).
- If it was the **entire** condition of a *rate* rule, the rate limit is kept but becomes unconditional (rate limiting is always convertible; only the managed-list scope-down is lost). If it was the entire condition of a *block/challenge* custom rule, that rule is dropped. The **Amazon IP reputation** and **Anti-DDoS** managed rule groups that the generated WebACL already includes cover that protection instead. Review the report and, if you want tighter coverage, add the **Anonymous IP list** managed rule group after deployment.

### AWS WAF hard caps and how the tool fits them

AWS enforces several per-WebACL caps that **cannot** be raised (not even via Service Quotas or Support):

| Cap | Limit | How the tool handles it |
|-----|-------|-------------------------|
| Rate-based rules per WebACL | 10 | Overflow rate-based rules are packed into referenced **rule groups** (≤4 each), which don't count against the 10. |
| Reference statements per WebACL | 50 (IP-set + regex-set + rule-group + **managed-rule-group** references all count) | Overflow IP-set references are packed into rule groups; the WebACL pays 1 reference per group. |
| WCU per WebACL | 5000 (over 1500 = extra charges until January 31, 2027; from February 1, 2027, WCU does not change the price, but over 2500 needs a limit increase through Service Quotas) | Calculated locally from the assembled template. If a WebACL exceeds 5000 the tool reports `STATUS: BLOCKED`. Packing cannot reduce the WCU, so you must simplify the rules. |
| Per rule group | ≤4 rate-based rules, ≤50 references, ≤5000 WCU | The packer fills a group up to ≤4 RBR / ≤50 refs and a **4500-WCU budget** (5000 cap minus a safety margin), then starts another group. |

The packer preserves Cloudflare's fixed phase order (custom → rate → managed) and rewrites label keys to the correct form when a rule moves into a rule group. So the default output is **2 WebACLs** even for configs that reference far more than 50 IP sets. The 50-reference cap no longer forces one WebACL per domain. A config is only undeployable (`STATUS: BLOCKED`, template still written for inspection) when a WebACL's WCU exceeds 5000 or a single rule is too complex to fit one rule group.

### Rate-limit semantics that change

- **`mitigation_timeout` (block duration) is lost.** Cloudflare can block a client for a fixed period after a breach. AWS WAF only blocks while the trailing-window rate stays over the limit (unblocks ~≤30s after it drops). AWS has no equivalent, so this field is not carried through. The rate rule still converts (limit + window), only the fixed block duration is dropped. This limitation applies to the whole feature, so it is documented here and not called out per rule in the generated report.
- **Low thresholds are scaled up, never dropped.** AWS's minimum rate limit is 10 per evaluation window ({60,120,300,600}s). A Cloudflare rate below that moves to the first longer window where the same rate gives at least 10 requests, rounded up. If no window does, the rule becomes 10 requests per 600 seconds. That is more permissive than the original, and the report says so for the rule.
- **Counters are per-WebACL-instance.** One WebACL attached to N CloudFront distributions shares one counter across them (matches Cloudflare's zone-wide intent). The tool does not merge distinct rate rules, because a shared counter would throttle a client spreading across paths at a fraction of each rule's intended threshold.
- **Some rate rules are dropped entirely (reported `NON_CONVERTIBLE`).** When an AWS rate-based rule can't reproduce a rate rule's counting semantics, the whole rule is reported for manual recreation instead of being converted to a wrong threshold. There are three cases. `requests_to_origin`: Cloudflare counts only origin-bound / cache-miss requests, but a CloudFront-scoped WebACL runs before the cache and counts every request, so the same threshold trips far sooner. `counting_expression`: a separate counting expression has no AWS equivalent. The third case is any aggregation whose characteristics are not a subset of `{ip.src, cf.colo.id}` containing `ip.src`: header/cookie/path/ASN keys would need RBR `CUSTOM_KEYS`, and a `cf.colo.id`-only or empty set has no per-source-IP key. Each such rule is listed in the report.

## General Limitations

### Manual review required

The generated configuration requires manual review before production deployment. Pay special attention to:
- Complex conditional logic and regular expressions
- Origin routing rules (verify correct backend mapping)
- Cache TTL values (verify business requirements)
- Security-sensitive headers

### Features not configured by this tool

- **CloudFront access logging**: involves decisions (S3 bucket, log format, shared vs per-domain) outside migration scope.
- **Lambda@Edge**: the tool generates no Lambda@Edge functions. Everything runs in CloudFront Functions. If you need one, for example to change error responses, add it to the generated Terraform module yourself.
- **Custom error pages with inline content**: the tool does **not** generate CFF+KVS error pages (that path was retired). Custom error rules convert to native `custom_error_response` when CloudFront can express the status/path/remap, otherwise they are reported non-convertible (see the Custom Error rows above).
- **DNS cutover**: the tool generates CloudFront distributions but does not modify DNS records. You must update DNS to point to CloudFront after verifying the configuration.

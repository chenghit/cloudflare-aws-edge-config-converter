# CDN Conversion Policy — Exact / Lossy / Non-Convertible Decision Rules

> Status: in force. Last updated 2026-12-24. This is the authoritative conversion boundary for the CDN
> pipeline. [limitations.md](./limitations.md) has the user-facing summary.

## Purpose

This tool migrates a Cloudflare edge configuration to AWS CloudFront. It is a **migration tool, not a
Cloudflare runtime emulator.** CloudFront and Cloudflare are not feature-for-feature equivalent, so the
tool converts only what CloudFront can express with clear, verifiable equivalence, and it **reports**
everything else instead of guessing.

This document is the single source of truth. It tells users what to expect before they run the tool, and
it is the boundary the pipeline code (processors, validators, generator) must enforce. When the code and
this document disagree, this document wins and the code is the defect.

## Core principle: fail closed

Every source construct **in the rule files the pipeline reads** (see "What the pipeline reads" below) gets
exactly one outcome, and the default outcome is `NON_CONVERTIBLE`. A construct is converted only if it
appears on an explicit convertible list below **and** the generated CloudFront configuration or function
code is provably equivalent. Anything not proven equivalent is reported, never silently dropped and never
widened in scope.

Cloudflare features the pipeline does **not** read at all (Workers, Snippets, Page Shield, and the rest of
the "Explicitly not converted" list) cannot enter the outcome ledger. They are surfaced by a separate,
lightweight **ignored-feature report**: it lists the known backup files that are present but not processed,
so an unconverted feature is visible to the user instead of silently missing.

Two consequences the implementation must honor:

1. **Unconvertibility is decided in the processor**, as a first-class `NON_CONVERTIBLE` outcome that is
   recorded and lets the rest of the configuration continue converting.
2. **A source construct the tool does not support never aborts the migration.** A hard abort is reserved
   for an internal converter bug. A legal-but-unsupported Cloudflare construct is reported, not fatal.

We do not add machinery to *precisely characterize the unsupported space*. The question at every leaf is
only: "is this on the convertible list, and does it render provably-correct output? If not, non-convertible."

## Three outcomes and how they relate to run status

| Outcome | Meaning | Reported as |
|---|---|---|
| `EXACT` | CloudFront reproduces the Cloudflare behavior faithfully. | Converted, no warning |
| `LOSSY` | Converted, with a known behavioral difference the user must review. | Converted, with a warning + reason |
| `NON_CONVERTIBLE` | No faithful CloudFront equivalent. Not converted. | Reported with a reason + suggested alternative |

Process **STATUS reflects whether the run completed and the artifact is deployable, not how much
converted.** A completed run with expected `LOSSY`/`NON_CONVERTIBLE` items is still `STATUS: OK`. NC is the
normal result of a migration, not a failure, and it is aggregated in `migration-report.html`. The existing status
tokens keep their current meaning and exit codes (`_STATUS_EXIT`):

- `OK` (exit 0): run completed; artifact deployable.
- `BLOCKED` (exit 0): valid but undeployable as-is (a hard quota / WCU cap).
- `PARTIAL` (exit 3; exit 1 from `cdn-preprocess.py`): **some domains failed to process** (an execution
  problem). NC does **not** trigger this.
- `ERROR` (exit 1): a validator found a defect in the generated files.
- `FATAL` (exit 2): the step can't continue: missing or unreadable input, or an internal ledger-integrity
  breach (a converter bug).

Conversion **completeness** is a *separate* field in the report, independent of process STATUS:
`COMPLETE_EXACT` (every outcome EXACT) vs `PARTIAL_WITH_NC` (some LOSSY/NC). A normal migration with
expected NC is `STATUS: OK` + `PARTIAL_WITH_NC`. (This supersedes an earlier L2 plan that would have made
NC flip STATUS to PARTIAL, which collides with PARTIAL's existing exit-3 "domains failed" meaning.)

## What the pipeline reads

The CDN pipeline reads `DNS.txt`, `SSL.txt`, `Cache-Level.txt`, the account-level IP lists, bulk redirect
lists and bulk redirect rules, and exactly these Cloudflare rule exports. **Any other file in a backup is not read and
therefore not converted** (it appears in the ignored-feature report, and the "Explicitly not converted"
list below explains why):

Redirect Rules, URL Rewrite Rules, Configuration Rules, Origin Rules, Cache Rules, Request Header
Transform, Response Header Transform, Custom Error Rules, Compression Rules, Managed Transforms, Cloud
Connector Rules.

`SSL.txt`, `Cache-Level.txt` and the contents of `Bulk-Redirect-Rules.txt` are missing from backups made
before 2026-12-24. The report then says that they were not read.

## Convertible core, per rule family

| Rule family | Converts (`EXACT`, unless noted) | Non-convertible |
|---|---|---|
| **Redirect Rules** | CFF viewer-request. Target + condition built from the core allowlist below. | Target/condition using a non-core function, field, or operator. |
| **Bulk Redirects** | CFF viewer-request + KVS. Each item of a list that an enabled rule uses becomes a KVS entry. If two lists have the same URL, the first rule wins. | Items with `subpath_matching: true`, a query string in the source URL, or an `http://` source URL. Rules with a condition other than "the URL is in the list". |
| **URL Rewrite Rules** | CFF viewer-request. `concat` / `regex_replace` / `wildcard_replace` on `uri.path` / `full_uri` are core. | Non-core function or scope. |
| **Configuration Rules** | Only the two settings the processor maps: the protocol to the origin (from the `ssl` mode, see [Protocols](#protocols-2026-12-24)) and minimum TLS version (`min_tls_version`). Every minimum TLS value becomes `TLSv1.2_2021` by design. It counts as `EXACT`, but any other source value than 1.2 gets a warning: 1.0 and 1.1 are raised, 1.3 is lowered. | Everything else: `always_use_https`, HTTP-version toggles, `email_obfuscation`, `browser_check`, `rocket_loader`, `mirage`, `polish`, `hotlink_protection`, `security_level`, `opportunistic_encryption`, `server_side_excludes`, `minify`, etc. |
| **Origin Rules** | CFF `updateRequestOrigin` with `host` / `host_header` / `port` / `sni` (the SSL mode decides the protocol, or the port if the mode is unknown), or an independent cache behavior. All origin rules that match a request go into one `updateRequestOrigin` call, because a second call clears the first. A Host override to the S3 bucket that is already the origin is dropped as unnecessary. On an S3 site, a rule that sends one or more paths to a non-S3 host makes that host the origin of their behaviors. | Non-path scope, an override CloudFront cannot represent, an override from an S3 origin to another bucket, or one to a non-S3 host on a condition other than the path. |
| **Cache Rules** | Cache policy on a path-pattern behavior (TTL, cache key). Scope must reduce to a single CloudFront path pattern (`*` `?` only). `cache: true` / `cache: false` on a condition that is not a path → the cache decision in the CFF (see [Default caching](#default-caching-2026-12-24)). | Regex / multi-field / negated-path scope; `status_code_ttl`; `serve_stale`; `origin_error_page_passthru`; `cache_reserve`; `read_timeout`; respect-origin after a TTL override; `browser_ttl` reset; any `ip.src` condition. |
| **Request Header Transform** | CFF viewer-request + ORP. `set` / `remove` of a writable header with a core-allowlist value. Removing `Cookie` clears `request.cookies` after all header rules, so the other header rules still see the cookies and the Cache Rules don't. | `add` / append (both phases, see below); disallowed/read-only headers; setting `Cookie`, which Cloudflare doesn't allow either; dynamic value using a non-core function or field. |
| **Response Header Transform** | `remove`, and `set` with a fixed value, on all requests or on paths → Response Headers Policy. It also applies to error responses. Any other condition, a dynamic value, a CORS header, or a value the policy rejects (empty, not ASCII, longer than 1,783 characters) → CFF viewer-response, **`LOSSY`** (the function does not run on origin 4xx/5xx, custom-error, or WAF-blocked responses). Setting `Set-Cookie` to a fixed `name=value; attributes` replaces all cookies of the response, in the CFF. See [Response headers](#response-headers-2026-12-24). | `add` / append duplicate; CORS credentials + wildcard (see [Scope-reset decisions](#scope-reset-decisions-2026-08-12)); a security header (HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Content-Security-Policy, X-XSS-Protection) with a fixed value on a condition that is not a path, or with a value the policy can't express; `Set-Cookie` with a dynamic value. |
| **Custom Error Rules** | Native `custom_error_response` only: supported status codes (400, 403, 404, 405, 414, 416, 500–504) with `response_page_path` / response-code remap. | Inline body (see [Scope-reset decisions](#scope-reset-decisions-2026-08-12)); response-phase condition; dynamic headers/logic; unsupported status code. |
| **Compression Rules** | Cache policy `enable_gzip` / `enable_brotli`. | Scope CloudFront cannot express; any `ip.src` condition. |
| **Managed Transforms** | `True-Client-IP`, the removal of `X-Powered-By`, and the security headers without `Expect-CT`, which browsers no longer use. | Every other managed transform (Cloudflare-specific). |
| **Cloud Connector Rules** | An independent behavior selected by path pattern. | Any non-path condition (behaviors select on path only). |

### Response headers (2026-12-24)

CloudFront applies the response headers policy first and the viewer-response function after it (tested). The
converter uses the policy where it can, because a viewer-response function doesn't run when the origin
answers with 400 or higher.

- If several rules change the same header, the last one wins. A rule moves from the policy to the function
  when the function already changes this header in an earlier rule.
- A rule also moves to the function when its path crosses the path of another behavior, for example `*.js`
  and `/api/*`. The policy would then cover only some of its requests. A security header with a fixed value
  doesn't move. It is reported for the behaviors it can't cover.
- A rule for a path moves to the function when a rewrite can bring requests to this path or away from it, for
  example `/` → `/index.html`. CloudFront selects the policy by the path before the rewrite, Cloudflare
  applies the rule to the path after it.
- A path test that ignores upper and lower case stays in the function, because path patterns are
  case-sensitive.
- When the policy removes `Server` or `Date`, CloudFront adds its own.

### Cookies of cached responses (2026-12-24)

Cloudflare doesn't cache a response with `Set-Cookie`. If a Cache Rule sets the edge TTL, it removes the cookie
and caches the response. CloudFront stores the cookie and sends it to every visitor who gets the cached
response, even with a minimum TTL of 0 (tested). **The converter doesn't remove cookies.** The report lists the
rules, paths and domains where this can happen as the first risk, because only the owner knows if the origin
sets cookies there. A cookie that was removed by mistake would break logins without any message.

The fix belongs to the origin. Tested on CloudFront:

| Response of the origin | TTL 0 / 7,200 / 31,536,000 | Fixed edge TTL |
|---|---|---|
| No `Cache-Control`, or `max-age=600` | Cached with the cookie | Cached with the cookie |
| `no-cache="Set-Cookie"`, alone or with `max-age` | Cached without the cookie | Cached without the cookie |
| `private`, `no-store` or `no-cache` | Not cached | Cached with the cookie |

### Default caching (2026-12-24)

Cloudflare decides per request whether a response may be cached. Without a Cache Rule it caches only certain
file extensions, for two hours if the origin sends no `Cache-Control`. CloudFront has no such rule. The
converter reproduces it in these steps:

1. The default cache policy has TTLs of 0, 7,200 and 31,536,000 seconds, and all query strings are in the
   cache key.
2. The viewer-request function starts with the extension list and an `Authorization` check, then applies
   every Cache Rule that sets `cache`. The last match wins. A request that must not be cached gets an
   `x-cf-cache-bypass` header with a random value. The header is part of the cache key, so the request always
   goes to the origin. The function removes the header if a client sends it.
3. A cache behavior gets the function only if its requests can have different answers. If a Cache Rule
   decides for all of them, the cache policy alone is enough.
4. A behavior that has the function only for the extension list follows the Terraform variable
   `cloudflare_default_caching`. It is `true` by default. With `false`, the behavior has no function and a
   default TTL of 0, so CloudFront follows the origin's `Cache-Control`. The report tells the user when this
   is safe.

Two cases need more care:

- Cache Rules see the path after a rewrite, but CloudFront selects the behavior before it. If a rewrite can
  run on a behavior, the function decides there.
- `cache: true` also covers requests with an `Authorization` header. Cloudflare then checks the response,
  which a function cannot do. Behaviors that such a rule reaches have `Authorization` in the cache key.

`edge_ttl.mode: bypass_by_default` gives TTLs of 0, 0 and 31,536,000 seconds.

### Cache key (2026-12-24)

The CloudFront cache key must separate at least what the Cloudflare key separates. It may separate more, which
lowers the hit rate but never mixes responses.

| Cloudflare `cache_key` | CloudFront cache key |
|---|---|
| `custom_key.header` `include`, `check_presence`, `contains` | The header |
| `custom_key.cookie` `include`, `check_presence`, `contains` | The cookie |
| `custom_key.user.geo` | `CloudFront-Viewer-Country` |
| `custom_key.user.lang` | `Accept-Language` |
| `custom_key.user.device_type`, `cache_by_device_type` | The desktop, mobile and tablet `CloudFront-Is-*-Viewer` headers |
| `custom_key.host.resolved` and the rest | `NON_CONVERTIBLE` |

The report warns where the CloudFront key is finer (presence checks, `contains`, language).

### Protocols (2026-12-24)

Viewers always get `redirect-to-https`. CloudFront redirects before a function runs, so a condition on
`http://` can never match in a function:

- A rule that only redirects `http://` to `https://` becomes the viewer protocol policy. A path condition
  on such a rule is widened to the whole domain, with a warning.
- Another rule that needs an `http://` request is `NON_CONVERTIBLE`. If `http://` is one branch of an `or`,
  the rest of the rule is converted and the branch is reported.

The Cloudflare SSL mode decides the protocol to the origin: Off and Flexible give http on port 80, the other
modes https on port 443. A Configuration Rule for the whole domain wins over the zone setting. An S3 website
endpoint always gets http, because it has no https.

### Hosts (2026-12-24)

Every host test in a condition is evaluated against the DNS name of the distribution. The result is true or
false for a normal name, and the test disappears. For a wildcard record such as `*.example.com`, a host with
its own DNS record never reaches the wildcard, so a test for it is false there. A test that is true for some
requests only stays in the condition and runs in the function. A setting for the whole
distribution cannot do that, so it is `NON_CONVERTIBLE` there. An enabled rule that matches no converted
domain is listed in the report.

## The core expression allowlist

Conditions and dynamic values convert **only** when built entirely from this allowlist. Anything else is
`NON_CONVERTIBLE`.

- **Condition fields** (string- or boolean-typed only):
  - Request fields: `http.host`, `http.request.uri.path` (and `.extension`), `http.request.uri.query`,
    `http.request.full_uri`, `http.request.uri`, `http.request.method`, `http.user_agent`, `http.referer`,
    named request cookies / headers / query args.
  - Geolocation fields CloudFront provides as **string-valued** native headers: `country`
    (`CloudFront-Viewer-Country`), `city`, region name (`CloudFront-Viewer-Country-Region-Name`),
    `region_code` / `subdivision_1` (`CloudFront-Viewer-Country-Region`), `postal_code`, `timezone`.
  - **Derived geo fields (explicit tool feature):** `continent` (string, e.g. `EU` / `AS`) and
    `is_in_european_union` (`is_eu`, boolean). CloudFront has no native header for either; the tool derives
    them from `CloudFront-Viewer-Country` via a **versioned, tested** country→continent / country→EU KVS
    table, seeded into the store. Outcome is `EXACT` *with a geo-source caveat*: given the CloudFront
    country code the derived mapping is deterministic and exact, but Cloudflare-vs-CloudFront geo-provider
    differences in the country itself remain reported in `migration-report.html` (the same caveat applies to
    every native geo field, not just the derived ones). **Exception:** `continent == "T1"` (Cloudflare's Tor
    pseudo-continent), or a set containing `"T1"`, is `NON_CONVERTIBLE`. CloudFront has no Tor equivalent,
    so it cannot be derived from country. The two derived fields are kept because EU/continent compliance
    targeting is a real customer need.
  - Device flags (`CloudFront-Is-*-Viewer`, string `"true"`/`"false"`) where used.
- **Operators**: `eq`, `ne`, `contains`, `starts_with`, `ends_with`, `wildcard`, `strict_wildcard`,
  `matches` (regex, rendered into the CFF; it is not a native path pattern), `in` (string set), and their
  negations.
- **Dynamic-value functions**: `concat`, `regex_replace`, `wildcard_replace`, `lower`, `upper`. These are
  the functions the generator renders with a proven runtime equivalent.

**Explicitly NOT on the allowlist → `NON_CONVERTIBLE`:**

- **Numeric-valued geolocation fields**: `asnum`, `latitude`, `longitude`, `metro_code`. CloudFront sends
  these as header text; a numeric comparison needs a parse + fail-closed handling, and they do not occur in
  practice. Off the allowlist.
- **`ip.src` as a scalar comparison**. Only an `in_kvs` IP-list membership is meaningful, and CIDR lists are
  themselves NC (use AWS WAF). A bare `ip.src eq/ne/contains` is NC.
- **Float values, and numeric or otherwise non-string sets.**
- **The function long tail**: `split`, `join`, `sha256`/`sha1`/`md5`/`hmac`, `decode_base64`/`encode_base64`,
  `url_decode`/`url_encode`, `to_string`, `substring`, `lookup_json_string`/`lookup_json_integer`,
  `remove_query_args`, `remove_bytes`, `uuidv4`, `all`. `len` and `any` convert in conditions, not in
  values: `len(field)`, and `any(...)` around one comparison of a named header, cookie or query argument.

**Rationale.** Across the example configurations the pipeline reads, only `concat`, `regex_replace`,
`wildcard_replace`, `starts_with`, `ends_with` and the string/boolean fields above actually occur. The
long-tail functions and the numeric / `ip.src`-scalar comparisons do not appear at all, and each one needs
bespoke, hard-to-prove codegen (this is precisely the surface that produced repeated correctness defects).
They are reported non-convertible until a real configuration demonstrates the need **and** a proven
renderer with a runtime-equivalence test exists.

## Explicitly not converted (Cloudflare features)

These Cloudflare features have no faithful CloudFront configuration equivalent. Most are **not even read**
by the pipeline (they appear in the ignored-feature report); a few are read but reported
`NON_CONVERTIBLE`. Any AWS alternative listed is a manual step.

| Feature | Decision | Why / alternative |
|---|---|---|
| Workers | Abandon | Arbitrary business code + platform bindings. Cannot infer intent from config. → Lambda@Edge / standalone Lambda. |
| Snippets | Abandon (default) | Simple header/URL logic is already covered by declarative rules; complex Snippets need code migration. |
| Page Rules (legacy) | Abandon | Deprecated. Migrate to modern Rules first. |
| Trace | Abandon | Diagnostic feature, not a CloudFront setting. |
| Always Online | Abandon | Cloudflare-proprietary offline cache. |
| Argo Smart Routing | Abandon | Cloudflare network capability; no CloudFront equivalent. |
| Tiered Cache / Smart Tiered Cache | Abandon | Different internal cache topology. |
| Cache Reserve | Abandon | Cloudflare storage/cache product. |
| Early Hints | Abandon or report only | No direct CloudFront migration item. |
| Image Resizing / Polish / Mirage / WebP | Abandon | Cloudflare image optimization; AWS needs a separate design, do not auto-guess. |
| Rocket Loader / Minify | Abandon | Front-end rewrite/optimization, not a CloudFront native feature. |
| Page Shield | Abandon | Cloudflare security product. Suggest AWS WAF/monitoring, do not convert. |
| Browser Check / Security Level | Abandon | Cloudflare scoring/challenge policy; no equivalent mapping. |
| Hotlink Protection | Abandon auto-conversion | Achievable with Referer logic, but that is a security rewrite; confirm manually. |
| Server Side Excludes | Abandon | Cloudflare-proprietary. |
| DNSSEC | Abandon | Tool does no DNS cutover and must not change zone security settings. |
| Load Balancers / Pools | Abandon | CloudFront origin failover / ALB needs an architecture decision. |
| SaaS Fallback Origin | Abandon | Different architecture. |
| TLS Client Auth / mTLS | Abandon | CloudFront viewer mTLS is not a simple rule mapping. |
| Ciphers / TLS 1.3 / Zero RTT / Opportunistic Encryption | Mostly abandon | Keep only the CloudFront-expressible minimum protocol version; do not guess the rest. |
| WebSockets / IPv6 / HTTP2 / HTTP3 | Convert only where a CloudFront native switch is clearly equivalent | Otherwise report for manual confirmation. |
| URL Normalization | Generate nothing | CloudFront already normalizes per RFC 3986; note in report. |
| Managed Transforms (except True-Client-IP, the removal of X-Powered-By and the security headers) | Abandon | Cloudflare-proprietary. |
| Custom Pages | Abandon auto-migration | Not a CloudFront `custom_error_response`; user must host the page on an origin. |
| WAF Managed Rules | Do not port the Cloudflare rules themselves | Use AWS managed rule groups; confirm manually. |
| WAF `$cf.*` managed lists | Abandon direct conversion | Cloudflare intelligence is not exportable. |
| WAF API Abuse / SaaS / mTLS | Abandon | Different product capability and architecture. |
| WAF rate `mitigation_timeout` | Drop + report | AWS WAF has no fixed block duration. |

## Scope-reset decisions (2026-08-12)

Decisions of 2026-08-12 that narrowed the conversion scope. The code follows them:

| Item | Decision |
|---|---|
| Custom Error inline body via CFF+KVS | → `NON_CONVERTIBLE`. Keep only native `custom_error_response` (status / `response_page_path` / remap). |
| CORS credentials + wildcard-origin workaround | → `NON_CONVERTIBLE`. The Fetch/CORS standard forbids `Access-Control-Allow-Credentials: true` with `*` (browsers reject the response); CloudFront neither rejects nor fixes the combination, and the ~60-TLD wildcard substitution is not a faithful equivalent of an unconditional `*`+credentials rule. |
| Broad Cloudflare dynamic-expression coverage | → Narrow to the core function allowlist above. Complex, edge, and hard-to-prove functions default to `NON_CONVERTIBLE`. |
| Conditional cache-bypass forced-miss | → Keep the existing capability. **Changed on 2026-12-24:** it now also covers Cloudflare's default extension list and `cache: true` rules, because without them CloudFront cached private pages. It decides only whether a request may be cached. |
| Geo `continent` / `is_in_european_union` | → **KEEP** as an explicit, documented tool feature. `EXACT` (with the geo-source caveat) for the seven real continents / EU membership, derived from `CloudFront-Viewer-Country` via a versioned, tested country→continent / country→EU KVS table. A deliberate exception to "native-only," justified because the derivation is provably exact given the country code. **`continent == "T1"` (Tor) → `NON_CONVERTIBLE`** (no CloudFront equivalent). EU/continent compliance targeting is a real customer requirement. |

## How this is enforced (implementation contract)

- **One authority.** The convertible lists above are represented once in code and consumed by the
  processor, the chunk/JS validators, and the generator. No component keeps its own separate allowlist.
- **Processor decides the outcome.** Each processor classifies every source leaf `EXACT` / `LOSSY` /
  `NON_CONVERTIBLE` against this policy and records it in the outcome ledger.
- **The sink aborts only on an internal bug.** `_append_viewer_op` (and peers) raise a fatal ledger error
  only when an internal producer emits a malformed op, never as the mechanism for rejecting a legal source
  construct (that is a processor NC decision made earlier).
- **Status is orthogonal to completeness.** NC/LOSSY never change process STATUS; they set the report's
  completeness field (`COMPLETE_EXACT` / `PARTIAL_WITH_NC`) and are listed with reasons in
  `migration-report.html`. Nothing is dropped without a record.
- **Geo forwarding is a hard contract, not best-effort.** A converted geo condition
  (`country`/`city`/region/`postal_code`/`timezone`/`continent`/`is_eu`) requires all of: the needed
  `CloudFront-Viewer-*` / `CloudFront-Is-*-Viewer` header forwarded via the behavior's **origin request
  policy**, the KVS association on the request/response function, and the seed data for any derived table.
  If any of those is missing, that is a converter bug or a deploy blocker, never a runtime best-effort
  fallback. Forwarding is bounded by the ORP header quota (a soft per-policy limit, ~10 CloudFront headers):
  a domain whose rules need more native headers than the budget is a **surfaced quota/deploy concern**
  (raise the quota, or reduce the fields), not a silent drop. [limitations.md](./limitations.md)
  describes how the tool chooses each behavior's ORP.

---

*AWS capability boundaries used above (the CloudFront-Viewer-* / CloudFront-Is-*-Viewer header inventory,
the absence of any continent/EU header, and CloudFront Response Headers Policy CORS behavior) were verified
against AWS documentation on 2026-08-12. The credentials+wildcard rule is per the WHATWG Fetch standard.*

# CDN Conversion — Design Model

The mental model behind how the CDN pipeline maps Cloudflare rules to CloudFront.
This is **direction, not implementation** — the details (condition trees, walkers,
codegen) live in the code and its comments.

**The pipeline already implements everything below.** Read this to *debug or
extend* the pipeline, or to explain a conversion result to a user — **not** to
hand-edit generated Terraform/JS or to "fix" a rule the pipeline marked
non-convertible. The CDN pipeline is deterministic and 0-LLM by design (see
`SKILL.md` for how to run it); it owns the conversion decisions. If a result
looks wrong, the fix is a code change with a regression test, not a manual
override.

This file is the *why* (direction). The **code and its comments are the source
of truth for the *how*** — when a detail here and the code disagree, the code
wins and this file is what's stale. See the code map at the end for where each
decision lives.

## 1. One proxied CNAME → one CloudFront distribution

The pipeline reads DNS first and creates **one CloudFront distribution per
proxied Cloudflare CNAME** (each with its own alternate domain name). This is the
foundation everything else builds on: "which distribution?" is always answerable
before any rule is looked at.

## 2. Two orthogonal dimensions

Every Cloudflare rule is placed along **two independent axes**. Keep them
separate — conflating them is where conversions go wrong.

- **Host-match → which distribution(s).** Does the rule match `http.host`?
  - matches a specific host → applies to **only that host's** distribution
  - no host match → zone-wide → applies to **every** distribution
  - `not (http.host eq x)` / `http.host ne x` → **every distribution except x's**
    (an *exclude*, not global — this was a real fail-open when treated as global)
- **Path-convertibility → which behavior.** Does the rule match a `uri` /
  `uri.path` / `full_uri` that reduces to a CloudFront path pattern (only `?`/`*`,
  no regex)?
  - yes → its own **ordered cache behavior** for that path
  - no → the distribution's **default (`*`) behavior**

Both answers come from one function, `fold_host`. It evaluates every host test
against the DNS name of the distribution. A test that is true or false for all of its
requests disappears from the condition. If the whole condition becomes false, the
rule doesn't apply to that domain. A test that depends on the request stays and is
rendered into the function: `len(http.host) gt 5`, or `http.host eq "a.ex.com"` on a
`*.ex.com` record. `fold_condition` does the same for `http://` tests, which are
always false because viewers are redirected to https.

## 3. Only then, pick the mechanism

After the behavior is chosen (step 2), attach the mechanism that carries the
rule's effect to **that behavior**:

- **Policy** (cache policy / origin-request policy / response-headers policy) —
  for anything expressible as native CloudFront config.
- **CloudFront Function (CFF)** — viewer-request / viewer-response logic.
- **Lambda@Edge**: never generated.

Mechanism is the *last* decision, not the first. "It's a header rule" or "it's a
redirect" does not decide the distribution or the behavior — host-match × path
does.

Whether a request may be cached is a decision of its own. Cloudflare makes it per
request (extension list, `Authorization`, Cache Rules, last match wins), CloudFront per
behavior. `_decide_caching_per_behavior` works out for each behavior if all of its
requests have the same answer. If so, the cache policy is enough. If not, the
viewer-request function decides and forces a miss with a random header in the cache
key. A rewrite can change the answer for a behavior, because Cache Rules see the new path
and CloudFront picked the behavior by the old one. See "Default caching" in `docs/conversion-policy.md`.

## 4. A CFF's headers must reach the behavior it runs on (the ORP invariant)

This is the subtle one. Two facts about CloudFront combine into a trap:

- **Behaviors don't inherit function associations.** A CFF must be associated to
  **every** behavior it should run on, explicitly. A zone-wide + all-path rule's
  shared viewer-request CFF is therefore correctly attached to *every* behavior.
- **Native `CloudFront-Viewer-*` headers only appear in the CFF event if the
  behavior's origin-request policy forwards them.** `CloudFront-Viewer-Country`,
  `-City`, `-ASN`, TLS/JA3/JA4, device-type, viewer-address, etc. are not in the
  event by default.

So a CFF that reads a native header needs that header forwarded in the ORP of
**each behavior it runs on** — including path-specific ones. A geo-gated rule
landing on a `/some/path` behavior reads an **undefined** header unless that
behavior's ORP forwards it. (Some headers — Viewer-Address, ASN, TLS/JA3/JA4 —
are ORP-only and can't go in a cache policy.)

Field → header mapping is only half the job; the header has to physically reach
the behavior. The pipeline attaches the custom ORP to every behavior for exactly
this reason. An S3 origin gets a separate ORP that forwards only those headers, because
the viewer's Host would break the OAC signature. For the same reason, a path that an Origin
Rule sends from an S3 site to another host needs that host as the behavior's own origin
(`_leave_s3_for_other_origins`). `updateRequestOrigin` alone changes where the request goes,
not what the behavior forwards.

`updateRequestOrigin({domainName})` without `hostHeader` keeps the viewer's Host if the ORP
forwards it (tested live, the AWS documentation says otherwise). Emit `hostHeader` whenever
the rule sets one, also when it equals the origin's name.

## 5. When something can't convert, say so — never silently drop or widen

If a rule's scope can't be expressed as a single CloudFront path (e.g. a
multi-field geo condition), or its action has no CloudFront equivalent, it's
recorded **non-convertible in `migration-report.html`**. The two failure modes to
never accept are **silent drop** (rule vanishes) and **silent widening** (a
path/host-scoped setting applied site-wide, or a gated action firing
unconditionally). Fail *closed* and *visible*.

Cloudflare/AWS caveat worth remembering when reading results: Cloudflare's geo
comes from IPinfo, CloudFront's from MaxMind — same field, occasionally different
answer for edge IPs. Noted in `migration-report.html`.

## Code map — where each decision lives

All paths are under `converter/scripts/`. Use this to find the code behind a
model decision instead of guessing; grep within the file for the specifics.

| Model decision | File |
|---|---|
| CNAME → distribution; A/AAAA-IP and cloudfront.net-loop origins excluded | `cdn-parse-dns.py` |
| Expression → condition tree; `fold_condition` / `fold_host`; path-pattern extraction | `cdn_expr_parser.py` |
| Per-rule conversion + non-convertible decisions | `cdn_rule_processors.py` |
| Host routing, behavior placement, cache decision per behavior, origin protocol, bulk redirect lists | `cdn-preprocess.py` |
| Policy dedup, final IR, warnings and counts (`ir/cdn_summary.json`) | `cdn-finalize.py` |
| `migration-report.html` | `generate-report.py`, `report_risks.py` (what a warning means for the user), `report_cdn.py` (appendix), `report_blocks.py` |
| Condition/action → CFF JS | `cdn-generate-js.py` |
| Event object a CFF receives (cookies are in `request.cookies` and `response.cookies`, not in `headers`) | `cff-event-structure.json` |
| Distribution `main.tf`; **custom ORP attached to every behavior** | `cdn-generate-tf-scaffold.py` |
| Shared cache/ORP/response-header policies | `cdn-generate-shared-policies.py` |
| IR structural checks (incl. ORP-header consistency) | `cdn-validate-chunk.py` / `cdn-validate-final.py` |
| Generated-JS checks (forbidden syntax, IR coverage, KVS, size) | `cdn-validate-js.py` |

# Cloudflare to AWS Edge Migration Tool | [中文](./README_CN.md)

> [!NOTE]
> **This project is archived and no longer maintained.** The code stays here as-is. Cloudflare, CloudFront and AWS WAF keep changing, so review anything it generates before you deploy it. If you're migrating by hand, [`waf-design.md`](converter/references/waf-design.md) and [`cdn-design.md`](converter/references/cdn-design.md) still explain how Cloudflare rules map to AWS.

**Automatically convert Cloudflare configurations to AWS edge service configurations through AI conversation**

This tool reads a Cloudflare configuration backup (produced by the bundled backup script in `backup/`) and generates ready-to-deploy AWS WAF (CloudFormation) and CloudFront (Terraform) configurations — including cache policies, CloudFront Functions, Lambda@Edge, and KVS data.

## Quick Start

No install step. Clone the repo, then let your AI agent (Claude Code, Kiro CLI, Codex, Cursor, etc.) drive it.

```bash
git clone https://github.com/chenghit/cloudflare-aws-edge-config-converter.git
```

First, point your agent at the repo so it knows how to drive the pipeline:

```
Read AGENTS.md in /path/to/cloudflare-aws-edge-config-converter.
```

It reads `AGENTS.md` → `converter/SKILL.md` and is now ready to run.

**Next, you need a Cloudflare config backup** — the converter reads one, it does not pull from the Cloudflare API itself. If you don't have one yet, the `backup/` directory in this repo has a script that produces it, and the agent will guide you through running it (it never sees your API credentials — you configure those yourself). See [Getting a backup](#getting-a-backup). Already have a backup? Point the agent at it.

Then tell the agent to convert:

```
Convert my Cloudflare config at /path/to/cloudflare-backup to AWS.
```

You can scope it:

```
Convert Cloudflare security rules in /path/to/cloudflare-backup to AWS WAF
Convert CDN configuration in /path/to/cloudflare-backup to CloudFront Terraform
Convert all Cloudflare configuration in /path/to/cloudflare-backup to AWS
```

Once the conversion finishes, each pipeline writes a report — `conversion_report.md` for CDN and `README_aws-waf-deployment.md` for WAF — with every deploy step, quota concern, and manual action. You can then ask the agent to deploy for you, e.g.:

```
Read the conversion report and deploy it to AWS for me.
```

The agent follows the report's deploy steps (Terraform apply / CloudFormation) and tells you the manual prerequisites first. **Heads up for CDN: provision your ACM certificates in us-east-1 before deploying** — each distribution needs a cert whose SAN covers its host (a multi-level subdomain like `app.eu.example.com` needs `*.eu.example.com`, not `*.example.com`). The generated `resolve-certs.py` matches your ISSUED certs to each host by SAN coverage and fills in the ARNs; it stops and tells you exactly what to provision if a host has no covering cert. Review the report before approving; you stay in control of what gets applied.

Always provide the **backup root directory** (the one containing `account/` and zone subdirectories like `example.com/`). Do **not** provide a subdirectory — both WAF and CDN pipelines need files from the `account/` directory (IP lists for WAF, bulk redirect lists for CDN) that live outside the zone directory.

For testing without your own config, use `examples/cloudflare-configs/`.

## Prerequisites

- **An AI coding agent** — Claude Code, Kiro CLI, Codex, Cursor, or any agent that can read a markdown file and run shell commands. The agent only needs to understand user intent, run scripts, and translate deployment guides for non-English users. Tools that support the Agent Skills format (Kiro CLI, Claude Code) auto-discover `converter/SKILL.md`; other tools read `AGENTS.md` (many read it automatically) or you point them at it.
- **Terraform** >= 1.8.0 with AWS Provider >= 6.x — [Install Terraform](https://developer.hashicorp.com/terraform/install). Required for CDN pipeline only. WAF pipeline uses CloudFormation (no Terraform needed).
- **Python 3** — Required by both WAF and CDN pipeline scripts. WAF pipeline is entirely Python-based (expression parsing, analysis, validation, CloudFormation generation). CDN uses Python for rule preprocessing, IR validation, and finalization (Stages 3–7.6). Pre-installed on macOS and most Linux distributions. No third-party packages needed for the conversion pipeline (stdlib only). **Post-conversion**: CDN domains with KVS (bulk redirects, IP lists, error pages) generate a `seed-kvs.py` script that requires `boto3` **with the CRT extra** for CloudFront KeyValueStore SigV4a signing — install with `pip install 'boto3[crt]'` (quote it) before deploying. Plain `boto3` will fail seeding with a signing error.
- **Model**: No model requirement for the conversion pipeline itself — all scripts are deterministic Python with zero LLM invocations.
- **For the backup step**: `bash`, `curl`, and `jq`. See `backup/README.md`.
- **ACM certificates** (CDN only): CloudFront requires certs in us-east-1. Provision certificates whose SANs cover your hosts before deploying — one wildcard covers a single label, so `*.example.com` covers `www.example.com` but a deeper `app.eu.example.com` needs `*.eu.example.com` (one cert may carry both as SANs). The generated `resolve-certs.py` matches ISSUED certs to each host by SAN coverage and fills the ARNs into a tool-owned `certs.auto.tfvars.json` per domain; run it before `terraform apply`, or override a pick with `-var cert_arn_<san>=arn:...`.
- **Input format**: Works with backups produced by the bundled `backup/` script. NOT compatible with [cf-terraforming](https://github.com/cloudflare/cf-terraforming) — see [Why Not cf-terraforming?](./docs/why-not-cf-terraforming.md).

## What Gets Converted

| Cloudflare | AWS Equivalent | Pipeline |
|------------|---------------|----------|
| WAF rules, Rate Limiting, IP Access | AWS WAF Web ACL (CloudFormation) | WAF |
| Cache Rules | CloudFront cache policies + cache behaviors | CDN |
| Origin Rules | CloudFront Functions (`updateRequestOrigin`) or cache behaviors | CDN |
| Redirect Rules | CloudFront Functions (viewer-request) | CDN |
| URL Rewrite Rules | CloudFront Functions (viewer-request) | CDN |
| Bulk Redirects | KVS + CloudFront Functions | CDN |
| Request Header Transform | CloudFront Functions + Origin Request Policy | CDN |
| Response Header Transform | Response Headers Policy + CloudFront Functions | CDN |
| Compression Rules | Cache policy `enable_gzip` / `enable_brotli` | CDN |
| Custom Error Rules | CloudFront custom error responses | CDN |
| Cloud Connector Rules | Independent cache behaviors with separate origins | CDN |

Not all Cloudflare features have CloudFront equivalents. Non-convertible items are recorded in `conversion_report.md` for manual review — never silently dropped. See [Limitations and Caveats](./docs/limitations.md) for the complete list.

## How It Works

Your AI agent reads `converter/SKILL.md` and acts as an orchestrator that runs deterministic Python scripts for both WAF and CDN pipelines.

**WAF pipeline** (all Python, zero LLM): analyze IP lists → analyze custom rules → analyze rate limits → merge → validate → generate CloudFormation (**rule-group overflow packer keeps each WebACL under AWS's hard caps**)

The WAF pipeline generates 2 WebACLs (website + api). A rule-group overflow packer keeps each WebACL under AWS's hard per-WebACL caps — 10 rate-based rules and 50 reference statements — by offloading overflow into referenced rule groups (which don't count against those caps). So exceeding 50 references no longer forces a per-host split. `--force-split` (one WebACL per proxied domain, with host conditions stripped) remains available if you want it for other reasons. Each WebACL includes search engine labeling (Googlebot/Bingbot/YandexBot), Anti-DDoS with search engine exclusion, and an always-on challenge rule (Count mode — user activates after review). A config is only undeployable if a WebACL's WCU exceeds the 5000 hard cap or a single rule is too complex to fit one rule group; the tool then reports `STATUS: BLOCKED` (template still written for inspection).

**CDN pipeline** (0 LLM stages + 10 Python scripts): **parse DNS + generate scope (Python)** → **preprocess rules (Python)** → **validate IR (Python)** → **finalize + dedup (Python)** → **validate final IR (Python)** → **generate shared policies (Python)** → **generate per-domain Terraform scaffold (Python)** → **generate per-domain test scripts (Python)** → **generate per-domain JS (Python)** → **validate JS (Python)**

All CDN stages are deterministic Python scripts. No LLM subagents. No user interaction during conversion — Stage 1 parses DNS and generates `domain_scope.json` automatically. Certificate ARNs are filled at deploy time by the generated `resolve-certs.py` (ACM SAN-coverage match), not guessed by a Terraform data source. The entire tool (WAF + CDN) is zero LLM.

```mermaid
flowchart TD
    User([User]) -->|"Convert WAF / CDN / All"| Main["Orchestrator"]

    Main -->|WAF| WAF_A1["🐍 IP Analyzer"] --> WAF_A2["🐍 Custom Rules"] --> WAF_A3["🐍 Rate Limits"] --> WAF_M["🐍 Merge + Validate"] --> WAF_G["🐍 Generate CFN (2 WebACLs + rule-group packing)"] --> WAF_C{Over a hard cap?}
    WAF_C -->|"No"| WAF_Done([CloudFormation ✅])
    WAF_C -->|"WCU>5000 / rule too big"| WAF_B([STATUS: BLOCKED — simplify + re-run])

    Main -->|CDN| CDN1["🐍 DNS Parser"] --> CDN3["🐍 Preprocess"]
    CDN3 --> CDN4["🐍 V1 Validate"]
    CDN4 -->|PASS| CDN5["🐍 Finalize"]
    CDN5 --> CDN6["🐍 V2 Validate"]
    CDN6 -->|PASS| CDN7["🐍 Shared Policies"]
    CDN7 --> CDN75["🐍 TF Scaffold"]
    CDN75 --> CDN76["🐍 Test Scripts"]
    CDN76 --> CDN8["🐍 JS Gen"]
    CDN8 --> CDN9["🐍 JS Validate"]
    CDN9 -->|PASS| CDN_Done([CDN Terraform + JS ✅])

    style Main fill:#f9f,stroke:#333
    style WAF_Done fill:#9f9,stroke:#333
    style WAF_B fill:#fdd,stroke:#333
    style CDN_Done fill:#9f9,stroke:#333
```

**Fully automated conversion:** No user interaction during conversion. DNS parsing generates domain scope automatically. At deploy time, `resolve-certs.py` fills each distribution's ACM certificate ARN by matching your ISSUED us-east-1 certs to each host by SAN coverage (override any pick with `-var cert_arn_<san>=...`).

## CDN Pipeline Details

<details>
<summary>Output structure</summary>

```
cloudflare-to-aws-cdn/
├── dns_manifest.yaml
├── domain_scope.json
├── conversion_report.md             # Non-convertible rules + warnings
├── ir/                              # Intermediate representation (debug only)
│   ├── accumulator/
│   ├── final/
│   └── validation/
└── terraform/
    ├── modules/
    │   └── cloudfront_distribution/ # Shared module (do not edit)
    ├── shared/
    │   ├── policies.tf              # Deduplicated CachePolicy, ORP, RHP
    │   ├── functions.tf             # Shared CFF resources (content-hash dedup)
    │   ├── kvs-data.json            # Shared KVS data (if KVS dedup applies)
    │   └── seed-kvs.py             # Seed shared KVS after terraform apply
    └── domains/
        └── <domain>/
            ├── main.tf              # Module call (~50-80 lines)
            ├── outputs.tf
            ├── functions.tf         # Refs shared CFF or defines independent CFF
            ├── kvs.tf               # Only if bulk redirects exist
            ├── seed-kvs.py          # Only if KVS exists
            ├── test-cdn-rules.py    # Post-deployment validation script
            ├── functions/           # Only if domain has independent CFF
            │   └── <domain>_viewer_request.js
            └── lambda/              # Only if a default-cache-TTL rule needs it
```

</details>

<details>
<summary>Deployment order</summary>

Shared policies → Lambda@Edge (if any) → each domain independently → KVS data seeding → DNS cutover. See [Deployment Guide](./docs/deployment-guide.md) for step-by-step instructions.

</details>

<details>
<summary>Scaling and rate limits</summary>

- **Design target:** Tested with up to 54 proxied domains per zone. Larger zones should work — Python scripts process all domains in a single invocation.
- **One zone per run.** If your backup has multiple domains (normal — `config.example` ships with two), the agent converts them one at a time into separate output directories. No need to re-run the backup.
- **CFF quota:** Default 100 per account. Content-hash dedup automatically shares identical CFF across domains (e.g., 54 domains → 5 CFF). Only a concern if many domains have unique CFF logic.
- **KVS quota:** Default 50 per account (soft limit). Content-hash dedup shares identical KVS across domains (e.g., 54 domains → 2 KVS). [Request increase](https://docs.aws.amazon.com/servicequotas/latest/userguide/request-quota-increase.html) if still exceeded after dedup.

</details>

<details>
<summary>Expected conversion time</summary>

Conversion time depends on the number of rules/domains. Benchmark with the included `examples/cloudflare-configs/` (1 zone, 54 proxied domains, 80+ CDN rules + 20 WAF rules across 12+ rule types — including regex expressions, OR conditions, geo-based routing, CORS, bulk redirects, inline error pages, and KV store data):

| Pipeline | Time |
|----------|------|
| WAF | <1 second (all Python, no LLM) |
| CDN | <1 second (all Python, no LLM) |

Where the time goes:
- **WAF**: Entire Python pipeline finishes in <1 second (zero LLM invocations).
- **CDN**: All 10 Python stages finish in <1 second total. Fully automated, no user interaction.

Factors that affect conversion time:
- **Number of domains** does NOT affect performance — Python processes all domains in one invocation.

</details>

<details>
<summary>ACM certificates</summary>

CloudFront requires TLS certificates in **us-east-1**. A certificate covers a host only if one of its SANs is an exact match or a **same-level** wildcard — `*.example.com` covers `www.example.com` but NOT the apex `example.com` and NOT a deeper `app.eu.example.com` (which needs `*.eu.example.com`). One certificate can carry several SANs. Provision before deploying:

```bash
aws acm request-certificate \
  --domain-name "example.com" \
  --subject-alternative-names "*.example.com" "*.eu.example.com" \
  --validation-method DNS \
  --region us-east-1
```

Each distribution reads its ARN from a `cert_arn_<san>` Terraform variable. The generated `resolve-certs.py` (run from `terraform/`) lists your ISSUED us-east-1 certs, matches each host to one by SAN coverage, and writes the ARN into that domain's own `domains/<san>/certs.auto.tfvars.json` — a tool-owned file Terraform auto-loads (no HCL parsing, so comments/heredocs in your own files are never touched). A value already there is reused only while it stays valid (still ISSUED and still covering the host); a stale ARN is deleted and re-resolved. If a host has no covering cert it removes any stale file and stops with a provisioning list — so a blocked run genuinely fails closed. To override a pick, run that domain's apply with `-var 'cert_arn_<san>=arn:...'` rather than editing the generated JSON. An empty `cert_arn_<san>` fails `terraform plan` with a message naming the exact SAN coverage that host needs.

</details>

<details>
<summary>What the tool does NOT configure</summary>

- **CloudFront access logging** — involves S3 bucket decisions outside migration scope. Add `logging_config` to `main.tf` if needed.
- **DNS cutover** — distributions are created but DNS records are not modified.

</details>

<details>
<summary>AWS WAF quotas to be aware of</summary>

- **Reference statements per WebACL**: 50 (**hard limit**, cannot be increased — IP-set + regex-set + rule-group + managed-rule-group references all count)
- **Rate-based rules per WebACL**: 10 (**hard limit**)
- **WCU per WebACL**: 5000 (**hard limit**; over 1500 = extra charges)
- **IP sets per account per region**: 100 (soft limit, can request increase via support case)
- **WebACLs per account per region**: 100 (soft limit)

The pipeline generates 2 WebACLs and uses a rule-group overflow packer to keep each under the 10-rate-based-rule and 50-reference-statement hard limits (overflow goes into referenced rule groups, which don't count against those caps). In `--force-split` mode, cross-rule IP set deduplication kicks in when inline IP sets exceed 100. The generated deployment README includes a Quota Usage section showing actual consumption vs limits. See [Why CloudFormation](./docs/why-cloudformation.md) for details.

</details>

## Getting a backup

If you don't already have a backup, use the script bundled in `backup/`:

```bash
cd backup
cp config.example config
# Edit config: add your API Token (or Global API Key) and domains — see backup/README.md
./cloudflare_backup.sh          # macOS/Linux; Windows users run it via WSL
```

This writes `<zone>/<timestamp>/` and `account/<timestamp>/` directories — that parent directory is the path you give the converter. Your credentials live only in your local `config` file; the AI agent never reads or asks for them.

The backup script lives in `backup/` — it's part of this repo, so there's nothing else to install or clone.

## How to run

There is **no install step**. The scripts self-locate, so they run from wherever you clone the repo.

- **Skill-based agents** (Kiro CLI, Claude Code): they auto-discover `converter/SKILL.md` — just start a chat and describe what you want.
- **Any other agent** (Codex, Cursor, etc.): tell it to read `AGENTS.md` (many read it automatically) and follow it.

The agent establishes three paths — `$REPO` (the clone), `$OUT` (your chosen working dir for output), and `$CONFIG_PATH` (your backup) — and runs the pipeline. Output is written to `$OUT`, never inside the repo.

For advanced users: all pipeline stages are plain Python/Bash under `converter/scripts/` — run them directly. The WAF pipeline runs via `waf-pipeline.sh`; CDN stages are individual scripts. See `converter/SKILL.md` for the exact invocation order.

## More Information

- [Best Practices](./docs/best-practices.md)
- [Deployment Guide](./docs/deployment-guide.md)
- [Limitations and Caveats](./docs/limitations.md)
- [Troubleshooting](./docs/troubleshooting.md)
- [Why Not cf-terraforming?](./docs/why-not-cf-terraforming.md)
- [Why CloudFormation Instead of Terraform for WAF?](./docs/why-cloudformation.md)

## Related Resources

- [Kiro Documentation](https://kiro.dev/docs/)
- [Agent Skills Support in Kiro CLI](https://kiro.dev/changelog/cli/1-24/)
- [AWS WAF Documentation](https://docs.aws.amazon.com/waf/)
- [CloudFront Developer Guide](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/)
- [CloudFront Functions Runtime 2.0](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-javascript-runtime-20.html)

## License

[MIT](./LICENSE)

## Feedback and Contributions

For issues or suggestions, please submit an Issue or Pull Request.

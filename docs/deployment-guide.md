[中文](./deployment-guide_CN.md)

# Deployment Guide

This guide explains the output structure and deployment steps for each pipeline.

Open `migration-report.html` first. It has the deployment steps for your configuration, with the right template names, domains and WebACLs. This guide gives the background.

```
<output folder>/
├── migration-report.html           # Results and deployment steps (start here)
├── cloudflare-to-aws-waf/
└── cloudflare-to-aws-cdn/
```

Deploy WAF first, then CDN. The CDN configuration refers to the WebACL, so it has to exist already.

## WAF Pipeline Output

```
cloudflare-to-aws-waf/
├── waf-cloudformation.json          # CloudFormation template (deploy this)
├── waf-cloudformation.readable.json # Same rules with line breaks (for reading only)
└── ir/                              # Intermediate files (debug only)
```

A template over 1 MB is split into `waf-cloudformation-ipsets.json` and one or more `waf-cloudformation-webacls-<n>.json`. Deploy them in that order.

### WAF deployment

WAF uses CloudFormation. One command deploys everything:

```bash
cd cloudflare-to-aws-waf
aws cloudformation deploy \
  --template-file waf-cloudformation.json \
  --stack-name cloudflare-waf-migration \
  --region us-east-1
```

The template contains all IP sets, two Web ACLs (website + API/file), and
managed rule groups. CloudFormation creates the resources in the right order.

### WAF notes

- WAF resources with `Scope: CLOUDFRONT` must be in `us-east-1`.
- By default you get two Web ACLs: `waf-website` (search engine labeling + Anti-DDoS challenge + always-on challenge) and `waf-api-file` (Anti-DDoS challenge disabled, block sensitivity MEDIUM). AWS has hard caps per WebACL: 10 rate-based rules and 50 reference statements. To keep each WebACL under them, the generator moves the overflow rules into rule groups that the WebACL references. Exceeding 50 references no longer forces one WebACL per domain.
- `--force-split` generates one WebACL per proxied domain if you want that for other reasons. It moves overflow rules into rule groups in the same way.
- If a WebACL would exceed the 5000-WCU hard cap, or a single rule is too complex to fit one rule group, the generator still writes the template but reports `STATUS: BLOCKED`. Do **not** deploy it. Simplify the offending rules and re-run.
- Optional pre-deploy check: `python3 converter/scripts/waf-verify-wcu.py <output_dir> --profile <aws-profile>` compares each rule group's declared `Capacity` with AWS `CheckCapacity`. The WCU numbers come from a local calculation, so run this check if you have a profile. Without one, deploy as-is.
- All managed rules start in Count mode for monitoring. Switch to Block after you
  confirm there are no false positives.
- To protect a distribution, put the WebACL ARN into `web_acl_id` in the `module` block of the domain's `main.tf`.
  The report has commands for this. `aws wafv2 associate-web-acl` does not support CloudFront.
- The report lists the rules that were converted only in part or not at all. Read
  [Partly converted rules](./limitations.md#partly-converted-rules) before you deploy.

---

## CDN Pipeline Output

```
cloudflare-to-aws-cdn/
├── ir/                              # Intermediate files (debug only)
│   ├── accumulator/                 # Per-domain IR before finalization
│   ├── final/                       # Sorted, deduplicated IR
│   └── validation/                  # V1, V2, V3 validator reports
└── terraform/
    ├── modules/
    │   └── cloudfront_distribution/ # Shared module (do not edit)
    ├── shared/
    │   └── policies.tf              # Deduplicated CachePolicy, ORP, RHP resources + outputs
    └── domains/
        └── <sanitized_hostname>/
            ├── main.tf              # Module call to cloudfront_distribution
            ├── outputs.tf           # distribution_id, domain_name, hosted_zone_id
            ├── functions.tf         # aws_cloudfront_function resources
            ├── kvs.tf              # KVS store (only if bulk redirects exist)
            ├── kvs-data.json       # KVS seed data (only if bulk redirects exist)
            ├── functions/
            │   ├── <name>_viewer_request.js
            │   └── <name>_viewer_response.js   # Only if response header ops exist
            └── lambda/             # Only if a default-cache-TTL rule needs it
                └── default_cache_origin_response.js
```

### CDN deployment order

The CDN output uses independent Terraform root modules. **Deploy in this order:**

#### Step 1: Deploy shared policies

```bash
cd cloudflare-to-aws-cdn/terraform/shared
terraform init
terraform plan
terraform apply
```

This creates all deduplicated CloudFront cache policies, origin request policies,
and response headers policies. Domain modules look up these policies by name
using `data` sources, so they must exist before you deploy any domain.

#### Step 2: Deploy each domain

Each domain is an independent root module. Deploy them in any order:

```bash
cd cloudflare-to-aws-cdn/terraform/domains/cdn_example_com
terraform init
terraform plan    # Review: check origins, cache policies, function associations
terraform apply
```

Repeat for each domain. Deploying or changing one domain does not affect the
others.

The Lambda@Edge origin-response function (for the default cache-behavior TTL) is
fully automated. The scaffold generates the IAM role, archive, Lambda function,
and `qualified_arn` reference in `main.tf`, so you don't replace any ARN by hand.
That is the only Lambda@Edge this tool emits. There is no origin-request
function and no viewer-event Lambda@Edge. Viewer logic runs only in CloudFront
Functions (CFF). A CFF over the 10 KB limit is reported as `SIZE_EXCEEDED`, and you
simplify or split the Cloudflare rules. The tool never moves that logic to
Lambda@Edge.

#### Step 3: Seed KVS data (if any)

If a domain has `kvs-data.json`, the KVS store is created by Terraform but the
data must be seeded separately. Each domain with KVS has a generated
`seed-kvs.py` script:

```bash
cd cloudflare-to-aws-cdn/terraform/domains/cdn_example_com
python3 seed-kvs.py
```

The script reads `kvs-data.json` and writes entries in batches of 50 via the
`update-keys` API. Requires `boto3` (`pip install boto3`) and AWS credentials.

#### Step 4: Validate deployment

Each domain has a generated `test-cdn-rules.py` script for post-deployment
validation. Run it against the CloudFront distribution domain:

```bash
cd cloudflare-to-aws-cdn/terraform/domains/cdn_example_com
python3 test-cdn-rules.py d111111abcdef8.cloudfront.net
```

The script tests redirects, error pages, bulk redirects, and response headers
using curl. Items that require manual testing (IP-based rules, geo conditions,
origin overrides) are listed as SKIP with instructions.

#### Step 5: Update DNS

After verifying each CloudFront distribution is working:

1. Get the distribution domain name from Terraform output (e.g.,
   `d111111abcdef8.cloudfront.net`)
2. Update your DNS records to point to the CloudFront distribution:
   - For apex domains: Route 53 ALIAS record or CNAME flattening
   - For subdomains: CNAME record

### CDN notes

- Review `migration-report.html` before deploying. It lists everything that
  was not converted or behaves differently.
- The `ir/` directory is for debugging only. You don't need it for
  deployment. It contains the intermediate representation and validation
  reports used during conversion.
- **The shared module (`modules/cloudfront_distribution/`) should not be
  edited.** It's a generic wrapper. All domain-specific configuration is in
  each domain's `main.tf`.
- **CloudFront Functions have a hard 10KB size limit.** If a function exceeds
  this even after minification, the whole domain is reported as `SIZE_EXCEEDED`
  and you have to fix it by hand. The tool does not move viewer logic to
  Lambda@Edge, because it handles viewer events only with CloudFront Functions.
  Simplify or split the Cloudflare rules for that host, or drop rules that can't
  fit.
- **CloudFront KVS has a default quota of 50 stores per account.** If you have
  more than 50 domains using bulk redirects, [request a quota increase](https://docs.aws.amazon.com/servicequotas/latest/userguide/request-quota-increase.html)
  before deploying.
- **Lambda@Edge IAM roles may survive `terraform destroy`.** Edge replicas are
  cleaned up asynchronously (can take hours). If you destroy and re-deploy,
  you may need to `terraform import` the existing role. See
  [Troubleshooting](./troubleshooting.md#lambda-at-edge-iam-role-not-destroyed).

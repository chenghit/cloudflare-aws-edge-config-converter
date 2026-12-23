[中文](./why-not-cf-terraforming_CN.md)

# Why Not cf-terraforming?

[cf-terraforming](https://github.com/cloudflare/cf-terraforming) is Cloudflare's official tool for exporting configurations to Terraform. It's excellent for Terraform-based infrastructure management, but it's fundamentally incompatible with this migration tool.

## The Core Problem: Unpredictable File Structure

This tool's AI skills depend on a predictable file structure: fixed directory layout and fixed file names (`WAF-Custom-Rules.txt`, `Rate-limits.txt`, `IP-Lists.txt`, etc.). Skills use these known paths to trigger workflows and locate configuration data.

cf-terraforming requires users to manually specify output file names and paths for each resource type:

```bash
cf-terraforming generate --resource-type cloudflare_ruleset --zone $ZONE_ID > my-waf-rules.tf
cf-terraforming generate --resource-type cloudflare_list --account $ACCOUNT_ID > ip-lists.tf
cf-terraforming generate --resource-type cloudflare_rate_limit --zone $ZONE_ID > rate-limits.tf
# ... user chooses any file name and location
```

This means:
- File names are arbitrary. One user might name it `waf.tf`, another `my-rules.tf`
- Directory structure is arbitrary. Files could be in one directory, nested, or scattered
- There is no standard layout. Every user's export looks different

AI skills cannot reliably activate or locate configuration data when the file structure is unpredictable. The skill would need to ask "where did you put your files?" and "what did you name them?" That defeats the purpose of automation.

CloudflareBackup solves this by producing a fixed, predictable structure every time:

```
example.com/2026-01-12/
├── WAF-Custom-Rules.txt
├── Rate-limits.txt
├── IP-Lists.txt
├── IP-Access-Rules.txt
├── Redirect-Rules.txt
├── ...
```

One command produces the same structure every time. Skills know exactly where to find each configuration type.

## Secondary Issue: Still Requires API for Zone IDs

cf-terraforming cannot discover zone IDs from domain names. You must call the Cloudflare API first:

```bash
# cf-terraforming cannot do this:
cf-terraforming generate --resource-type cloudflare_ruleset --domain example.com
# Error: unknown flag: --domain

# You must call the API first:
ZONE_ID=$(curl -s "https://api.cloudflare.com/client/v4/zones?name=example.com" \
  -H "Authorization: Bearer $TOKEN" | jq -r '.result[0].id')

# Then call cf-terraforming:
cf-terraforming generate --resource-type cloudflare_ruleset --zone $ZONE_ID
```

If you're already calling the API to get zone IDs, CloudflareBackup can get both zone IDs and configuration data in one step.

## Comparison

| | cf-terraforming | CloudflareBackup |
|---|---|---|
| File structure | User-defined (unpredictable) | Fixed (predictable) |
| File names | User-defined (arbitrary) | Standardized |
| Zone ID discovery | Manual API call required | Automatic |
| Commands needed | Multiple (one per resource type) | One |
| AI skill compatibility | ❌ Cannot reliably locate files | ✅ Skills know exact paths |

## What cf-terraforming Is Actually For

cf-terraforming is designed for adopting Terraform to manage Cloudflare, not for migrating away from Cloudflare:

```
Use case: Manage Cloudflare via Terraform (continue using Cloudflare)
NOT for:  Migrate from Cloudflare to AWS
```

## Data Format Dependency

Beyond file discovery, the conversion pipeline has Python scripts (CDN Stages 1 and 3, plus the WAF analysis and count checks) that parse and transform configuration data. These scripts are built specifically for the data structure produced by CloudflareBackup, which mirrors the raw JSON responses from Cloudflare's REST API. Field names, nesting, expression syntax, and array structures all follow the Cloudflare API schema directly.

The pipeline has not been designed or tested against cf-terraforming's HCL output, Terraform state files, or any other backup format. Supporting a different input format would require rewriting the ingestion layer in the scripts (`cdn-parse-dns.py`, `cdn-preprocess.py`, `waf-analyze-*.py`, `waf-count-validate.py`, `waf-split-by-host.py`) that parse raw Cloudflare data into the pipeline's intermediate representation. Downstream scripts that operate on the IR would not need changes.

## The Bottom Line

The incompatibility is not about HCL parsing (AI handles that fine) or data quality. It's about file structure predictability and data format dependency. They are the foundation that makes automated skill-based workflows possible.

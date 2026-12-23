[中文](./troubleshooting_CN.md)

# Troubleshooting

## Script Execution Errors

**Problem**: A pipeline script fails with an error

**Solution**:
1. Check the `---RESULT---` block in the output. It contains the `STATUS`, `ACTION`, and `CONTEXT` fields
2. `STATUS: FATAL` means the error is unrecoverable. Check `CONTEXT` for the root cause
3. `STATUS: ERROR` with `ACTION: FIX` means user action is needed (e.g., a missing input file)
4. If the orchestrator gets confused, restart your agent in a new session

## Agent Not Recognizing the Request

**Problem**: The agent doesn't recognize the conversion request (or a skill-based agent doesn't auto-activate)

**Solution**: Use specific keywords in your request:
- For WAF: say "convert **security rules**" or "convert to **AWS WAF**"
- For CDN: say "convert **CDN configuration**" or "convert to **CloudFront**"
- For both: say "convert **everything**" or "**full migration**"

**Example**:
- ❌ Vague: "analyze my cloudflare config files"
- ✅ Specific: "convert **security rules** in /path/to/config to **AWS WAF**"

## Conversion Results Don't Meet Expectations

**Problem**: Generated configuration doesn't match expectations

**Solution**:
1. Check if Cloudflare configuration files are complete
2. Try converting again in a new conversation
3. Consider converting complex configurations in batches

## Context Confusion

**Problem**: AI mixes different projects or different rule types

**Solution**:
1. Stop the current conversation immediately
2. Start a new conversation
3. Convert only one type of rule for one project at a time

## CDN Python Script Errors

**Problem**: CDN Stages 3–6 (Python scripts) fail with an error

**Symptoms**:
- `cdn-preprocess.py` exits with code 1 (partial) or 2 (total failure)
- `cdn-validate-chunk.py` reports FAIL for one or more domains
- `cdn-finalize.py` or `cdn-validate-final.py` exits with error

> **Running scripts by hand?** Scripts are not on your `PATH`. Invoke them by their clone path (e.g. `python3 /path/to/clone/converter/scripts/cdn-preprocess.py`). Run them from the working directory where your output lives, so relative output paths like `cloudflare-to-aws-cdn` resolve. Commands below use bare names for brevity.

**Solution**:
1. Check the error output. Python scripts print specific error messages to stderr
2. For preprocess failures: check `cloudflare-to-aws-cdn/ir/accumulator/<domain>.error.json` for details
3. For validation failures: check `cloudflare-to-aws-cdn/ir/validation/chunk/<domain>-v1.json` or `final/<domain>-v2.json`
4. Common causes:
   - `domain_scope.json` not found → run Stage 1 (cdn-parse-dns.py) first
   - JSON parse error in Cloudflare config → check if the backup export is complete
   - Zone directory not found → verify the config path points to the backup root (containing `account/` and zone subdirectories)
5. To retry a single domain: `python3 /path/to/clone/converter/scripts/cdn-preprocess.py <config_path> cloudflare-to-aws-cdn --domain <hostname>`

## "found under multiple zones" Error

**Problem**: A script aborts with `ERROR: <file> found under multiple zones: [...]`

**Cause**: The config path points at a backup containing more than one zone (multiple domains). The scripts process one zone per run, so they refuse to guess which zone you meant.

**Solution**: This is expected for multi-domain backups. You don't need to re-run the backup. Convert each zone separately: point the pipeline at a directory that exposes only the target zone plus the shared `account/` directory. If you're driving this through an agent, it handles this automatically: it builds a per-zone view and converts each zone into its own output directory. If you run the scripts by hand, create a temp directory with symlinks to the one zone folder and `account/`, and pass that as the config path.

## CloudFront Console Cannot Edit Cache Behavior

**Problem**: Clicking on a cache behavior in the CloudFront console shows "Your CloudFront distribution behavior configuration page failed to load"

**Cause**: The distribution status is still `InProgress` (deploying to edge locations). The console cannot load the behavior edit page until deployment completes.

**Solution**:
1. Check distribution status: `aws cloudfront get-distribution --id <DIST_ID> --query 'Distribution.Status'`
2. Wait for status to become `Deployed`. This typically takes 5–15 minutes, longer for distributions with many cache behaviors or Lambda@Edge associations.
3. Or wait with: `aws cloudfront wait distribution-deployed --id <DIST_ID>`

## Lambda@Edge Function Cannot Be Deleted During Destroy

**Problem**: `terraform destroy` fails with `InvalidParameterValueException: Lambda was unable to delete ... because it is a replicated function`

**Cause**: When a CloudFront distribution is deleted, Lambda@Edge replicas at edge locations are cleaned up asynchronously by AWS. Until all replicas are gone, the Lambda function itself cannot be deleted. This typically takes 30–60 minutes but can occasionally take several hours.

**Solution**:

1. **Wait and retry** (recommended): Wait 30–60 minutes, then re-run `terraform destroy`. The replicas will eventually be cleaned up automatically.

2. **Remove from state and clean up later**: If you don't want to wait:
   ```bash
   cd cloudflare-to-aws-cdn/terraform/domains/<sanitized_domain>

   # List remaining resources
   terraform state list

   # Remove Lambda functions from state (they'll be cleaned up by AWS automatically)
   terraform state rm 'aws_lambda_function.<resource_name>'

   # Destroy remaining resources
   terraform destroy -auto-approve
   ```
   The Lambda function will be automatically deleted by AWS once all replicas are cleaned up (no manual action needed).

3. **Check replica status**: You can monitor whether replicas still exist:
   ```bash
   aws lambda list-versions-by-function --function-name cfcdn-<sanitized_domain>-origin-response --query 'Versions[?Version!=`$LATEST`].[Version,State]'
   ```

**Note**: This is an AWS-side limitation, not a Terraform or tool bug. The same issue occurs with manual deletion via the AWS Console or CLI.

## Lambda@Edge IAM Role Not Destroyed

**Problem**: `terraform apply` fails with `EntityAlreadyExists: Role with name cfcdn-<domain>-lambda-edge already exists` after a previous `terraform destroy`

**Cause**: Lambda@Edge functions are replicated to CloudFront edge locations. When you destroy a distribution, AWS asynchronously cleans up these replicas. This can take several hours. The IAM role cannot be deleted while replicas still reference it, so `terraform destroy` may fail to delete the role (silently or with a timeout error).

**Solution**:
1. Import the existing role into Terraform state:
   ```bash
   cd cloudflare-to-aws-cdn/terraform/domains/<sanitized_domain>
   terraform import aws_iam_role.<sanitized_domain>_lambda_edge cfcdn-<sanitized_domain>-lambda-edge
   ```
   Where `<sanitized_domain>` is the directory name under `domains/` (dots and hyphens replaced with underscores, e.g., `ext_c_letsmakeit_link` for `ext.c.letsmakeit.link`).
   Then re-run `terraform apply`.
2. Or wait a few hours for replicas to be cleaned up, then manually delete:
   ```bash
   aws iam detach-role-policy --role-name cfcdn-<sanitized_domain>-lambda-edge --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
   aws iam delete-role --role-name cfcdn-<sanitized_domain>-lambda-edge
   ```
   Then re-run `terraform apply`.


## A WAF Rule Matches More or Fewer Requests Than on Cloudflare

**Problem**: After deployment, a rule blocks legitimate requests, or lets requests through that Cloudflare stopped.

**Cause**: Usually the rule was converted only in part. AWS WAF has no match for some Cloudflare fields, and the converter removed those conditions.

**Solution**: Look for the rule under "Partly converted rules" in `migration-report.html`. The table shows the removed fields and the original expression. [Partly converted rules](./limitations.md#partly-converted-rules) explains the effect. Set the rule to Count while you add a replacement, for example a managed rule group. If the rule isn't in that table, look under "Converted rules with small differences".

## WAF CloudFormation "Duplicate Resource" Error

**Problem**: `aws cloudformation deploy` fails with `some resource in your request is a duplicate of an existing one`

**Cause**: A previous CloudFormation stack deployment failed and rolled back, but some resources (IP sets, WebACLs) were not fully cleaned up. CloudFormation cannot create resources with the same Name + Scope combination.

**Solution**:

1. Delete the failed stack:
   ```bash
   aws cloudformation delete-stack --stack-name cloudflare-waf-migration --region us-east-1
   aws cloudformation wait stack-delete-complete --stack-name cloudflare-waf-migration --region us-east-1
   ```

2. If residual resources remain after stack deletion, remove them manually:
   ```bash
   # List orphaned resources
   aws wafv2 list-ip-sets --scope CLOUDFRONT --region us-east-1
   aws wafv2 list-web-acls --scope CLOUDFRONT --region us-east-1

   # Delete each orphan (get Id and LockToken from the list output)
   aws wafv2 delete-ip-set --scope CLOUDFRONT --region us-east-1 \
     --name <name> --id <id> --lock-token <lock-token>
   aws wafv2 delete-web-acl --scope CLOUDFRONT --region us-east-1 \
     --name <name> --id <id> --lock-token <lock-token>
   ```

3. Re-deploy:
   ```bash
   aws cloudformation deploy \
     --template-file waf-cloudformation.json \
     --stack-name cloudflare-waf-migration \
     --region us-east-1
   ```

## WAF CloudFormation Stack Delete Fails with ThrottlingException

**Problem**: `aws cloudformation delete-stack` fails with `DELETE_FAILED` status. One or more WebACL or IP set resources fail to delete with `ThrottlingException`.

**Cause**: WAFv2 API write operations (including `DeleteWebACL`, `DeleteIPSet`) are limited to **1 request per second** per account per region. This is a fixed limit that cannot be increased. CloudFormation deletes resources in parallel, which can exceed this limit when the stack contains many WAFv2 resources (e.g., 50+ WebACLs).

**Solution**: Retry the delete. The second attempt only needs to delete the 1-2 remaining resources, which won't trigger throttling:

```bash
aws cloudformation delete-stack \
  --stack-name cloudflare-waf-migration \
  --region us-east-1
```

If the stack is stuck in `ROLLBACK_FAILED` (from a failed create), delete with `--retain-resources` for the stuck resources, then manually delete them:

```bash
# First, delete the stack and retain stuck resources
aws cloudformation delete-stack \
  --stack-name cloudflare-waf-migration \
  --retain-resources StuckResource1 StuckResource2 \
  --region us-east-1

# Then manually delete the retained IP sets via AWS Console or CLI
```

## STATUS: BLOCKED — a WebACL exceeds an AWS hard cap

**Problem**: The generate step reports `STATUS: BLOCKED` with `BLOCKED_ITEMS`. The template is still written (for inspection), but it will be **rejected at deploy** and must not be deployed as-is.

**Note on the 50-reference and 10-rate-based-rule caps**: you should rarely see BLOCKED for these. A rule-group overflow packer automatically moves overflow IP-set references and rate-based rules (RBRs) into referenced rule groups. There they don't count against the WebACL's 10-RBR / 50-reference caps. The WebACL pays just 1 reference per rule group. The packer also rewrites label keys to the correct cross-container form and recomputes each rule group's WCU. So a config that would once have needed one WebACL per domain now fits in the default 2 WebACLs. The 50-ref → `--force-split` fallback described in older docs no longer exists.

**When you will see BLOCKED** (the common cases):

1. **A WebACL's WCU exceeds the 5000 hard cap.** WCU is the sum of every rule's cost (counted per statement, see the WCU caps in [limitations](./limitations.md)) plus each referenced rule group's capacity. Moving rules into rule groups can't reduce it. The rules themselves cost too much.
   - **Fix**: simplify the offending WebACL's source Cloudflare rules, then re-run. Use fewer `contains`/regex byte matches, text transformations and regex-pattern-set references. Or move some hosts to a separate deployment with `--force-split`.

2. **A single rule is too complex to fit one rule group** (a lone rule whose own references/WCU exceed a rule group's limits, so it can't be offloaded).
   - **Fix**: split that one rule in Cloudflare (e.g. break a giant OR of IP lists into several rules), then re-run.

(Rarely, a WebACL with a very large number of distinct IP-set references can also report that the packer "cannot peel enough rules to fit direct caps". The fix is the same: reduce the rule/reference count for that host.)

`BLOCKED_ITEMS` names the specific WebACL/rule and the reason. After fixing the source, re-run the pipeline. Do not hand-edit the template.

**Optional WCU reconcile before deploy**: `python3 converter/scripts/waf-verify-wcu.py <output_dir> --profile <aws-profile>` calls AWS `CheckCapacity` for each rule group. If AWS computes a different number, the script corrects the declared `Capacity`. It only ever changes that integer, never rule logic. The WCU numbers in the report are a local calculation. Skip this check if you have no profile.

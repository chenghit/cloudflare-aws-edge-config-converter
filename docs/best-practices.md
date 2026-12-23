[中文](./best-practices_CN.md)

# Best Practices

## ✅ Recommended

1. **Convert One Project at a Time**
   - After completing conversion for one domain, start a new chat session
   - Avoid mixing configurations from multiple projects

2. **Provide the Backup Directory Path**
   - Example: `Convert security rules in /path/to/cloudflare-backup to AWS WAF`
   - The agent will automatically locate the configuration files within the backup directory

3. **Use Specific Keywords**
   - For WAF: mention "security rules" or "AWS WAF"
   - For CloudFront Functions: mention "transformation rules" or "CloudFront Functions"
   - For CDN analysis: mention "CDN configuration" or "CDN config"

4. **Read the Report Before You Deploy**
   - Open `migration-report.html` first and check "Partly converted rules". Those rules can match more or fewer requests than on Cloudflare. See [Limitations](./limitations.md#partly-converted-rules).

## ❌ Avoid

1. **Don't Mix Projects in One Conversation**
   - Mixing them causes context confusion and hallucination

2. **Don't Mix Rule Types in One Conversation**
   - Each pipeline (WAF vs CDN) has its own set of scripts. Both can run in one session since all scripts are deterministic Python.

3. **Don't Use Vague Descriptions**
   - ❌ "Help me convert Cloudflare configuration"
   - ✅ "Convert Cloudflare security rules to AWS WAF configuration"

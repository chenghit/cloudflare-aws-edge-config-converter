[English](./best-practices.md)

# 最佳实践

## ✅ 推荐

1. **一次只转换一个项目**
   - 完成一个域名的转换后，开启新的聊天会话
   - 避免在同一会话中混合多个项目的配置

2. **提供备份目录路径**
   - 示例：`Convert security rules in /path/to/cloudflare-backup to AWS WAF`
   - agent 会自动在备份目录中定位配置文件

3. **使用明确的关键词**
   - WAF：提到 "security rules" 或 "AWS WAF"
   - CloudFront Functions：提到 "transformation rules" 或 "CloudFront Functions"
   - CDN 分析：提到 "CDN configuration" 或 "CDN config"

4. **部署前先看报告**
   - 先打开 `migration-report.html`，看 "Partly converted rules" 这一节。这些规则命中的请求可能比 Cloudflare 多，也可能更少。见[局限性](./limitations_CN.md#部分转换的规则)

## ❌ 避免

1. **不要在一个会话中混合多个项目**
   - 会导致上下文混乱和幻觉

2. **不要在一个会话中混合不同规则类型**
   - 每条 pipeline（WAF 和 CDN）有各自的脚本集。两者可以在同一个会话中运行，因为所有脚本都是确定性 Python。

3. **不要使用模糊描述**
   - ❌ "帮我转换 Cloudflare 配置"
   - ✅ "将 Cloudflare 安全规则转换为 AWS WAF 配置"

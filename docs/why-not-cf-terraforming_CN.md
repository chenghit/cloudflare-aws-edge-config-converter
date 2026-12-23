[English](./why-not-cf-terraforming.md)

# 为何不用 cf-terraforming？

[cf-terraforming](https://github.com/cloudflare/cf-terraforming) 是 Cloudflare 官方的 Terraform 导出工具。用 Terraform 管理 Cloudflare，它很出色，但和本迁移工具根本不兼容。

## 核心问题：不可预测的文件结构

本工具的 AI skills 依赖可预测的文件结构：目录布局固定，文件名也固定（`WAF-Custom-Rules.txt`、`Rate-limits.txt`、`IP-Lists.txt` 等）。Skills 靠这些已知路径触发工作流、定位配置数据。

用 cf-terraforming 时，每种资源类型的输出文件名和路径都必须由用户手动指定：

```bash
cf-terraforming generate --resource-type cloudflare_ruleset --zone $ZONE_ID > my-waf-rules.tf
cf-terraforming generate --resource-type cloudflare_list --account $ACCOUNT_ID > ip-lists.tf
cf-terraforming generate --resource-type cloudflare_rate_limit --zone $ZONE_ID > rate-limits.tf
# ... 用户可以选择任意文件名和位置
```

这意味着：
- 文件名是任意的，有人可能叫 `waf.tf`，有人叫 `my-rules.tf`
- 目录结构是任意的，文件可能在一个目录、嵌套目录或分散各处
- 没有标准布局，每个用户的导出结果都不一样

文件结构不可预测，AI skills 就无法可靠地激活，也无法可靠地定位配置数据。Skill 得问"你把文件放哪了？"和"你给文件起了什么名？"，自动化就失去了意义。

CloudflareBackup 解决了这个问题，每次都生成固定、可预测的结构：

```
example.com/2026-01-12/
├── WAF-Custom-Rules.txt
├── Rate-limits.txt
├── IP-Lists.txt
├── IP-Access-Rules.txt
├── Redirect-Rules.txt
├── ...
```

一条命令，每次生成的结构都一样。每种配置类型在哪里，Skills 都准确知道。

## 次要问题：仍需 API 获取 Zone ID

cf-terraforming 无法从域名查到 zone ID，你必须先调用 Cloudflare API：

```bash
# cf-terraforming 做不到这个：
cf-terraforming generate --resource-type cloudflare_ruleset --domain example.com
# Error: unknown flag: --domain

# 你必须先调用 API：
ZONE_ID=$(curl -s "https://api.cloudflare.com/client/v4/zones?name=example.com" \
  -H "Authorization: Bearer $TOKEN" | jq -r '.result[0].id')

# 然后调用 cf-terraforming：
cf-terraforming generate --resource-type cloudflare_ruleset --zone $ZONE_ID
```

既然已经要调用 API 获取 zone ID，CloudflareBackup 可以一步到位获取 zone ID 和配置数据。

## 对比

| | cf-terraforming | CloudflareBackup |
|---|---|---|
| 文件结构 | 用户自定义（不可预测） | 固定（可预测） |
| 文件名 | 用户自定义（任意） | 标准化 |
| Zone ID 发现 | 需手动调用 API | 自动 |
| 所需命令数 | 多条（每种资源类型一条） | 一条 |
| AI skill 兼容性 | ❌ 无法可靠定位文件 | ✅ Skills 知道确切路径 |

## cf-terraforming 的实际用途

cf-terraforming 是为用 Terraform 管理 Cloudflare 设计的，不是为了从 Cloudflare 迁移走：

```
用途：用 Terraform 管理 Cloudflare（继续使用 Cloudflare）
不适用：从 Cloudflare 迁移到 AWS
```

## 数据格式依赖

除了文件发现之外，转换 pipeline 中有多个 Python 脚本（CDN 的 Stage 1 和 Stage 3，以及 WAF 的规则分析和数量核对）负责解析和转换配置数据。这些脚本完全针对 CloudflareBackup 产生的数据结构设计，也就是 Cloudflare REST API 的原始 JSON 响应格式。字段名、嵌套结构、表达式语法、数组结构都直接遵循 Cloudflare API schema。

Pipeline 没有针对 cf-terraforming 的 HCL 输出、Terraform state 文件或任何其他备份格式做设计或测试。要支持别的输入格式，就得重写相关脚本（`cdn-parse-dns.py`、`cdn-preprocess.py`、`waf-analyze-*.py`、`waf-count-validate.py`、`waf-split-by-host.py`）里的读取部分，也就是把 Cloudflare 原始数据解析成 pipeline 中间表示（IR）的那部分。操作 IR 的下游脚本不需要改动。

## 总结

不兼容和 HCL 解析（AI 处理得很好）、数据质量都无关，原因在文件结构的可预测性和数据格式的依赖。基于 skill 的自动化工作流，就建立在这两点上。

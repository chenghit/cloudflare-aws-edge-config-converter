[English](./deployment-guide.md)

# 部署指南

这篇文档说明各 pipeline 的输出结构和部署步骤。

先打开 `migration-report.html`。里面的部署步骤是按你的配置生成的，模板名、域名和 WebACL 都已填好。本文只讲背景。

```
<输出目录>/
├── migration-report.html           # 转换结果和部署步骤（先看这个）
├── cloudflare-to-aws-waf/
└── cloudflare-to-aws-cdn/
```

先部署 WAF，再部署 CDN。CDN 配置要引用 WebACL，所以 WebACL 得先建好。

## WAF Pipeline 输出

```
cloudflare-to-aws-waf/
├── waf-cloudformation.json          # CloudFormation 模板（部署这个）
├── waf-cloudformation.readable.json # 同样的规则，带换行，只供阅读
└── ir/                              # 中间文件（仅调试用）
```

模板超过 1 MB 时会分成 `waf-cloudformation-ipsets.json` 和若干个 `waf-cloudformation-webacls-<n>.json`，按这个顺序部署。

### WAF 部署

WAF 使用 CloudFormation，一条命令搞定：

```bash
cd cloudflare-to-aws-waf
aws cloudformation deploy \
  --template-file waf-cloudformation.json \
  --stack-name cloudflare-waf-migration \
  --region us-east-1
```

模板包含所有 IP sets、两个 Web ACL（website + API/file）和托管规则组。CloudFormation 自动处理资源创建顺序。

### WAF 注意事项

- `Scope: CLOUDFRONT` 的 WAF 资源必须在 `us-east-1`。
- **默认生成两个 Web ACL**——`waf-website`（搜索引擎标签 + Anti-DDoS challenge + always-on challenge）和 `waf-api-file`（Anti-DDoS challenge 禁用，block 灵敏度 MEDIUM）。rule-group overflow packer 把超出的规则移入被引用的 rule group，让每个 WebACL 保持在硬上限内（10 条速率规则、50 条引用语句）——因此引用超过 50 不再强制 per-domain 拆分。
- **`--force-split`**：如需按其他理由拆分，可生成每个代理域名一个 WebACL，同样走这个 packer。
- 若某 WebACL 的 WCU 超过 5000 硬上限，或单条规则复杂到无法装入一个 rule group，工具仍会写出模板但报告 `STATUS: BLOCKED`——**不要**部署，请简化相关规则后重跑。
- **可选的部署前校验**：`python3 converter/scripts/waf-verify-wcu.py <output_dir> --profile <aws-profile>` 会用 AWS `CheckCapacity` 核对每个 rule group 声明的 `Capacity`。WCU 数字是本地算的，有 profile 的话建议跑一次；没有就直接部署。
- 所有托管规则使用 Count 模式做初始监控。确认没有误报后再切换到 Block。
- 要让 distribution 受 WAF 保护，把 WebACL 的 ARN 填到该域名 `main.tf` 里 `module` 块的 `web_acl_id`。报告里有现成命令。`aws wafv2 associate-web-acl` 不支持 CloudFront。
- 报告列出了部分转换和没有转换的规则。部署前请先读[部分转换的规则](./limitations_CN.md#部分转换的规则)。

---

## CDN Pipeline 输出

```
cloudflare-to-aws-cdn/
├── ir/                              # 中间文件（仅调试用）
│   ├── accumulator/                 # 每个域名 finalization 前的 IR
│   ├── final/                       # 排序、去重后的 IR
│   └── validation/                  # V1, V2, V3 验证报告
└── terraform/
    ├── modules/
    │   └── cloudfront_distribution/ # 共享 module（别改）
    ├── shared/
    │   └── policies.tf              # 去重后的 CachePolicy, ORP, RHP 资源 + outputs
    └── domains/
        └── <sanitized_hostname>/
            ├── main.tf              # 调用 cloudfront_distribution module
            ├── outputs.tf           # distribution_id, domain_name, hosted_zone_id
            ├── functions.tf         # aws_cloudfront_function 资源
            ├── kvs.tf              # KVS store（仅在有 bulk redirects 时存在）
            ├── kvs-data.json       # KVS 种子数据（仅在有 bulk redirects 时存在）
            ├── functions/
            │   ├── <name>_viewer_request.js
            │   └── <name>_viewer_response.js   # 仅在有 response header 操作时存在
            └── lambda/             # 仅当某条 default-cache-TTL 规则需要时
                └── default_cache_origin_response.js
```

### CDN 部署顺序

CDN 输出使用独立的 Terraform root modules。**按这个顺序部署：**

#### 第 1 步：部署共享 policies

```bash
cd cloudflare-to-aws-cdn/terraform/shared
terraform init
terraform plan
terraform apply
```

这会创建所有去重后的 CloudFront cache policies、origin request policies 和 response headers policies。域名 module 通过 `data` source 按名称查找这些 policies——所以必须在部署任何域名之前先部署它们。

#### 第 2 步：部署各域名

每个域名是独立的 root module，部署顺序随意：

```bash
cd cloudflare-to-aws-cdn/terraform/domains/cdn_example_com
terraform init
terraform plan    # 检查一下：origins、cache policies、function associations
terraform apply
```

每个域名重复上面的步骤。域名之间互相独立——部署或修改一个不影响其他的。

Lambda@Edge origin-response 函数（用于 default-cache-behavior 的 TTL）是全自动的——scaffold 生成了 IAM role、archive、Lambda 函数和 `main.tf` 中的 `qualified_arn` 引用。不需要手动替换 ARN。这也是本工具唯一生成的 Lambda@Edge：没有 origin-request 函数，也没有 viewer 事件的 Lambda@Edge——viewer 逻辑只用 CloudFront Functions，超过 10 KB 硬限制的 CFF 会报告 `SIZE_EXCEEDED` 让你简化/拆分规则，绝不拆分到 Lambda@Edge。

#### 第 3 步：灌入 KVS 数据（如果有的话）

如果某个域名有 `kvs-data.json`，KVS store 由 Terraform 创建，但数据需要单独灌入。每个有 KVS 的域名都有生成好的 `seed-kvs.py` 脚本：

```bash
cd cloudflare-to-aws-cdn/terraform/domains/cdn_example_com
python3 seed-kvs.py
```

脚本读取 `kvs-data.json`，通过 `update-keys` API 按 50 条一批写入。需要 `boto3`（`pip install boto3`）和 AWS 凭证。

#### 第 4 步：验证部署

每个域名都有生成好的 `test-cdn-rules.py` 脚本用于部署后验证。用 CloudFront distribution 域名运行：

```bash
cd cloudflare-to-aws-cdn/terraform/domains/cdn_example_com
python3 test-cdn-rules.py d111111abcdef8.cloudfront.net
```

脚本使用 curl 测试重定向、错误页面、批量重定向和响应头。需要手动测试的项目（IP 规则、地理条件、origin 切换）会列为 SKIP 并附带说明。

#### 第 5 步：更新 DNS

确认每个 CloudFront distribution 正常工作后：

1. 从 Terraform output 拿到 distribution 域名（比如 `d111111abcdef8.cloudfront.net`）
2. 更新 DNS 记录指向 CloudFront distribution：
   - 根域名：Route 53 ALIAS 记录或 CNAME flattening
   - 子域名：CNAME 记录

### CDN 注意事项

- **部署前先看 `migration-report.html`**。没有转换的内容、转换后行为不同的内容，都列在里面。
- **`ir/` 目录仅用于调试。** 部署不需要它。里面是转换过程中用到的中间表示和验证报告。
- **共享 module（`modules/cloudfront_distribution/`）别改。** 它是通用 wrapper——所有域名特定配置都在各域名的 `main.tf` 里。
- **CloudFront Functions 有 10KB 硬大小限制。** 即使压缩后仍超限，则整个域名会报告 `SIZE_EXCEEDED` 交由人工处理——工具不会把 viewer 逻辑拆到 Lambda@Edge（viewer 事件只用 CloudFront Functions）。请简化/拆分该 host 的 Cloudflare 规则，或删除放不下的规则。
- **CloudFront KVS 默认配额是每账户 50 个 store。** 如果超过 50 个域名用了 bulk redirects，部署前先[申请配额提升](https://docs.aws.amazon.com/servicequotas/latest/userguide/request-quota-increase.html)。
- **Lambda@Edge IAM role 可能在 `terraform destroy` 后残留。** 边缘副本是异步清理的（可能需要几小时）。如果销毁后重新部署，可能需要 `terraform import` 已有 role。详见[故障排除](./troubleshooting_CN.md)。

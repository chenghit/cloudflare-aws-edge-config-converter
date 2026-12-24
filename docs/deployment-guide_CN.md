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

先部署 WAF，再部署 CDN。CDN 配置要引用 WebACL，WebACL 得先建好。

## WAF Pipeline 输出

```
cloudflare-to-aws-waf/
├── waf-cloudformation.json          # CloudFormation 模板（部署这个）
├── waf-cloudformation.readable.json # 同样的规则，带换行，只供阅读
└── ir/                              # 中间文件（仅调试用）
```

模板超过 1 MB 时会分成 `waf-cloudformation-ipsets.json` 和若干个 `waf-cloudformation-webacls-<n>.json`，按这个顺序部署。

### WAF 部署

WAF 使用 CloudFormation。模板没有分成多个文件时，一条命令搞定：

```bash
cd cloudflare-to-aws-waf
aws cloudformation deploy \
  --template-file waf-cloudformation.json \
  --stack-name cloudflare-waf-migration \
  --region us-east-1
```

模板超过 51 KB 时必须经过 S3，命令要加上 `--s3-bucket <你的桶>`。需要时，报告里的命令已经带上了。

模板包含所有 IP sets、两个 Web ACL（website + API/file）和托管规则组。CloudFormation 自动处理资源创建顺序。

### WAF 注意事项

- `Scope: CLOUDFRONT` 的 WAF 资源必须在 `us-east-1`。
- 默认生成两个 Web ACL：`waf-website`（搜索引擎标签 + Anti-DDoS challenge + always-on challenge）和 `waf-api-file`（Anti-DDoS challenge 禁用，block 灵敏度 MEDIUM）。AWS 对每个 WebACL 有硬上限：10 条速率规则、50 条引用语句。超出的规则会移到规则组，由 WebACL 引用，这样每个 WebACL 都不超限。引用超过 50 条，也不再需要按域名拆分 WebACL。
- 出于其他考虑想按域名拆分 WebACL，可以加 `--force-split`，每个代理域名生成一个 WebACL。超出的规则同样会移到规则组。
- WebACL 的 WCU 超过 5000 硬上限，或者单条规则太复杂、一个规则组装不下时，工具仍会写出模板，但会报告 `STATUS: BLOCKED`。这时**不要**部署，先简化相关规则再重跑。
- 可选的部署前校验：`python3 converter/scripts/waf-verify-wcu.py <output_dir> --profile <aws-profile>` 会用 AWS `CheckCapacity` 核对每个规则组声明的 `Capacity`。WCU 数字是本地算的，有 profile 的话建议跑一次；没有就直接部署。
- 托管规则一开始全部是 Count 模式，只做监控。确认没有误报后再切换到 Block。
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
    │   ├── policies.tf              # 去重后的 CachePolicy, ORP, RHP 资源 + outputs
    │   ├── functions.tf             # 共享函数和共享 KVS store
    │   ├── functions/               # 共享函数的代码
    │   ├── kvs-data.json            # 共享 KVS 数据（仅当多个域名共用 store）
    │   └── seed-kvs.py              # 导入共享 KVS 数据（仅当多个域名共用 store）
    └── domains/
        └── <sanitized_hostname>/
            ├── main.tf              # 调用 cloudfront_distribution module
            ├── outputs.tf           # distribution_id, domain_name, hosted_zone_id
            ├── functions.tf         # aws_cloudfront_function 资源
            ├── kvs.tf               # KVS store（仅当域名有自己的 store）
            ├── kvs-data.json        # KVS 种子数据（仅当域名有自己的 store）
            ├── seed-kvs.py          # 导入 KVS 数据（仅当域名有自己的 store）
            ├── test-cdn-rules.py    # 部署后的测试
            └── functions/           # 只有不共享的函数
                ├── <name>_viewer_request.js
                └── <name>_viewer_response.js   # 仅在有 response header 操作时存在
```

`resolve-certs.py` 在 `terraform/` 下，和 `shared/`、`domains/` 同级。

### CDN 部署顺序

CDN 输出是一组互相独立的 Terraform root module。**按这个顺序部署：**

#### 第 1 步：填好 ACM 证书

每个 distribution 都要有一张已签发的证书，证书在 `us-east-1`，并且能覆盖它的域名：

```bash
cd cloudflare-to-aws-cdn/terraform
./resolve-certs.py
```

脚本给每个域名找到匹配的证书，把 ARN 写进该域名的 `certs.auto.tfvars.json`。哪个域名没有匹配的证书，脚本会停下来，告诉你要申请什么。运行它需要 `boto3` 和 AWS 凭证。

#### 第 2 步：部署共享资源

```bash
cd cloudflare-to-aws-cdn/terraform/shared
terraform init
terraform plan
terraform apply
```

这一步创建去重后的全部 CloudFront cache policies、origin request policies 和 response headers policies，还有多个域名共用的函数和 KVS store。各域名的 module 会引用它们，所以要先部署这一步，再部署域名。

#### 第 3 步：部署各域名

每个域名是独立的 root module，部署顺序随意：

```bash
cd cloudflare-to-aws-cdn/terraform/domains/cdn_example_com
terraform init
terraform plan    # 检查一下：origins、cache policies、function associations
terraform apply
```

每个域名重复上面的步骤。部署或修改某个域名，不影响其他域名。

有些域名挂函数，只是为了实现 Cloudflare 按扩展名默认缓存的行为，报告里有清单。如果源站发的 `Cache-Control` 是对的，可以关掉，省下函数费用：在域名目录里新建 `caching.auto.tfvars`，写上 `cloudflare_default_caching = false`，再 apply 一次。

#### 第 4 步：导入 KVS 数据（如果有的话）

Terraform 只创建 KVS store，数据要单独导入。KVS 数据相同的域名共用一个 store，放在 `terraform/shared/`，这些域名自己的目录里就没有 `seed-kvs.py`。`shared/` 和各域名目录里，凡是有 `seed-kvs*.py` 的都要运行：

```bash
cd cloudflare-to-aws-cdn/terraform/shared
python3 seed-kvs.py

cd ../domains/cdn_example_com
python3 seed-kvs.py
```

脚本读取同目录的 `kvs-data*.json`，通过 `update-keys` API 按 50 条一批写入。需要 AWS 凭证和带 CRT 扩展的 `boto3`（`pip install 'boto3[crt]'`），只装普通 `boto3` 会报签名错误。

#### 第 5 步：验证部署

每个域名都有生成好的 `test-cdn-rules.py` 脚本，部署后用它验证。参数填 CloudFront distribution 域名：

```bash
cd cloudflare-to-aws-cdn/terraform/domains/cdn_example_com
python3 test-cdn-rules.py d111111abcdef8.cloudfront.net
```

脚本用 curl 测试重定向、错误页面、批量重定向和响应头。需要手动测试的项目（IP 规则、地理条件、origin 切换）会列为 SKIP，并附上说明。

#### 第 6 步：更新 DNS

确认每个 CloudFront distribution 正常工作后：

1. 从 Terraform output 拿到 distribution 域名（比如 `d111111abcdef8.cloudfront.net`）
2. 更新 DNS 记录指向 CloudFront distribution：
   - 根域名：Route 53 ALIAS 记录或 CNAME flattening
   - 子域名：CNAME 记录

### CDN 注意事项

- 部署前先看 `migration-report.html`。没有转换的内容、转换后行为不同的内容，都列在里面。
- `ir/` 目录仅用于调试，部署用不到。里面是转换过程中用到的中间表示和验证报告。
- **共享 module（`modules/cloudfront_distribution/`）别改。** 它是通用 wrapper，各域名自己的配置都在各自的 `main.tf` 里。
- **CloudFront Functions 有 10KB 硬大小限制。** 压缩后仍然超限的，整个域名会报告 `SIZE_EXCEEDED`，需要你手动处理。工具不会把 viewer 逻辑移到 Lambda@Edge，viewer 事件只用 CloudFront Functions。请简化或拆分该域名的 Cloudflare 规则，或删除放不下的规则。
- **CloudFront KVS 默认配额是每账户 200 个 store。** 数据相同的域名共用一个 store。报告仍然提示超限时，部署前先[申请配额提升](https://docs.aws.amazon.com/servicequotas/latest/userguide/request-quota-increase.html)。

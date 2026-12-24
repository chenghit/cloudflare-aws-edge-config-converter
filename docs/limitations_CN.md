[English](./limitations.md)

# 限制与注意事项

> **转换边界以此为准**：[docs/conversion-policy.md](./conversion-policy.md) 是权威规范，定义了哪些能转换（EXACT / LOSSY）、哪些报告为 `NON_CONVERTIBLE`、以及哪些 Cloudflare 功能根本不读取。本文说明面向用户的注意事项，以规范文档为准。

## CDN Pipeline——能转换的内容

CDN pipeline 把以下 Cloudflare 规则类型转换为 CloudFront 等价物：

| 规则类型 | CloudFront 等价物 |
|-----------|----------------------|
| Redirect Rules | CloudFront Functions (viewer-request) |
| URL Rewrite Rules | CloudFront Functions (viewer-request) |
| Configuration Rules | 最低 TLS 版本、回源协议（来自 SSL 模式） |
| Origin Rules | CloudFront Functions (`updateRequestOrigin`) 或独立 cache behaviors |
| Bulk Redirects | KVS + CloudFront Functions |
| Request Header Transform | CloudFront Functions + Origin Request Policy |
| Cache Rules（TTL / cache key） | Cache behaviors 上的 cache policies |
| Cache Rules（条件式 "Bypass cache"） | viewer-request CloudFront Function，对匹配的请求强制 cache miss（见下）；无条件 bypass → 语义等同 CachingDisabled 的自定义 cache policy（所有 TTL 为 0、无 cache-key 输入） |
| Cloud Connector Rules | 独立 cache behaviors + 独立 origins |
| Custom Error Rules | CloudFront custom error responses |
| Response Header Transform | Response Headers Policy + CloudFront Functions (viewer-response) |
| Compression Rules | Cache policy `enable_gzip` / `enable_brotli` |

### 按扩展名默认缓存

没有 Cache Rule 时，Cloudflare 只缓存特定扩展名的文件（`.js`、`.css`、`.jpg` 等，共 50 多种）。源站没发 `Cache-Control` 就缓存两小时。HTML 和 API 响应不缓存。CloudFront 没有这种规则，所以工具把这个判断写进 viewer-request 函数。Cache Rule 已经决定缓不缓存的 behavior，不挂这个函数。

函数每百万次请求收费 0.10 美元。如果源站给静态文件、页面和 API 响应都发了正确的 `Cache-Control`，就不需要这个判断。把某个域名的 Terraform 变量 `cloudflare_default_caching` 设成 `false`，就关掉了。只为这个判断挂函数的 behavior 会去掉函数，缓存多久由源站的 `Cache-Control` 决定。关掉能省函数费用的域名，`migration-report.html` 里有清单。

响应里带 `Set-Cookie` 的文件，Cloudflare 默认不缓存。CloudFront 会缓存，还会把同一个 cookie 发给所有访客。Cache Rule 只写 `cache: true`、不设 edge TTL 时，它管到的页面和 API 响应也是这样。Cache Rule 设了 edge TTL 的，Cloudflare 会删掉 cookie 再缓存，CloudFront 会留着。

工具不会删 cookie。哪些规则、路径和域名要检查，`migration-report.html` 里有清单。切 DNS 之前，在源站改好，三种办法选一种：

- 这些响应不设 cookie。
- 响应头加上 `no-cache="Set-Cookie"`，例如 `Cache-Control: max-age=600, no-cache="Set-Cookie"`。CloudFront 照样缓存，但不存 cookie。规则设了 edge TTL 时也有效。
- 发 `Cache-Control: no-store` 或 `private`，响应就不缓存。规则设了 edge TTL 时无效。

### 缓存键和 `Authorization`

Cloudflare 缓存键里的 header、cookie、语言、国家、设备类型，都会放进 CloudFront 的缓存键。语言，以及用 `check_presence`、`contains` 的 cookie 和 header，Cloudflare 会把值归类。CloudFront 按完整的值各存一份，命中率会低一些。报告会列出这类规则。

Cloudflare 的 Cache Rule 设了 `cache: true`，带 `Authorization` 的请求也能缓存，能不能共享再由响应决定。函数看不到响应，所以工具把 `Authorization` 加进缓存键。访客不会拿到别人的文件，只是每个值各存一份。

### 协议

访客用 `http://` 访问，一律跳转到 `https://`，即使 Cloudflare 原来允许 `http://`。CloudFront 先跳转，后运行函数。所以只针对 `http://` 请求的规则转不了，比如把 `http://example.com/promo` 跳到另一个网站。报告会列出这类规则。

CloudFront 用什么协议回源，看 Cloudflare 的 SSL 模式：Off 和 Flexible 用 http，其他模式用 https。2026-12-24 之前的备份里没有 SSL 模式，工具会用 https，并在报告里说明。

用 https 回源时，CloudFront 一定会检查源站证书，Cloudflare 的 Full 模式不检查。自签名、过期、域名不符的证书，以及 Cloudflare Origin CA 签的证书，都会让访客看到 502。请先换成公共 CA 签发的证书。

### 批量重定向

只转换已启用的批量重定向规则用到的列表。开了 `subpath_matching` 的条目，还有只针对 `http://` 的条目，不转换，会写进报告。2026-12-24 之前的备份里没有这些规则，工具会转换全部列表，并在报告里说明。

### 响应头

删除响应头，或者把它设成固定值，只要规则管全部请求或某些路径，就写进 Response Headers Policy。源站返回错误时，policy 照样生效。其他规则（按 header 或 cookie 判断、动态值、CORS header）写进 viewer-response 函数。源站返回 400 或更高的状态码时，CloudFront 不运行这个函数，响应头保持源站发来的样子。报告会标出这些规则。固定值的安全响应头（HSTS、`X-Frame-Options`、`X-Content-Type-Options`、`Referrer-Policy`、`Content-Security-Policy`、`X-XSS-Protection`）例外：条件不是路径时，不转换，只写进报告。

- 删除 `Server` 或 `Date`：源站的值会去掉，但 CloudFront 会加上自己的。
- 设置 `Set-Cookie`：值必须是 `name=value; Path=/` 这样的固定文本。响应里原有的 cookie 会全部换掉。
- 每个账号默认最多 20 个自定义 response headers policy，每个 policy 最多 10 个自定义 header。超了，运行时会提醒。

### 条件式缓存绕过（cache bypass）

CloudFront 没有请求时“跳过缓存”的开关。缓不缓存由 behavior 上的 cache policy 定死，而 behavior 只按路径选择，不看 cookie、header 和 query。Cloudflare 的 Cache Rule 却可以按条件 bypass 缓存，例如带 `wordpress_logged_in` cookie 时，或者 `?test=true`。转换这类规则时，工具会生成 viewer-request CloudFront Function，给匹配的请求注入 `x-cf-cache-bypass` header。这个 header 的值每个请求都不同，并且算进 cache key。于是每个匹配请求的 cache key 都是唯一的，必然 miss，必然回源。这是强制 **miss**，不是真正的跳过：响应仍会存下来，只是存在永不复用的一次性 key 下。对访客来说，效果完全一致。

支持的 bypass 条件：能在边缘计算的字段都可以，包括整个 cookie 字符串（`http.cookie`）、query / user-agent / path 子串、method、referer，以及 geo/device 的 `CloudFront-Viewer-*` 字段。具名的 cookie、header、query 参数有三种写法能转：判断有没有（`len(http.request.cookies["name"]) > 0`）、比较第一个值（`http.request.cookies["name"][0] eq "v"`）、比较任意一个值（`any(http.request.cookies["name"][*] eq "v")`）。bypass 条件和其他所有规则类型共用同一个 CFF 条件渲染器，别处能转的这里都能转。

注意：
- `[0]` 以外的下标、`all(...)`、`any(...)` 里放多个比较，都**不**转换。工具会报告为 non-convertible，不去猜它的意图。
- bypass 在哪些 behavior 上运行，哪些 behavior 就多一次 CFF 调用开销。它会写入 cache key，所以匹配的请求还会留下一次性缓存条目。这些条目无害，永不复用，会自然过期淘汰。

### 源站转发与 Host 覆盖

Cloudflare 把完整请求转发给源站。CloudFront 会剥掉所有不在 cache key 里的内容，除非有 **origin request policy (ORP)** 转发。每个 behavior 的 ORP 按以下优先级选择。选择以 domain 为单位，all-or-nothing，所以不会出现 behavior 转发的内容少于它的 CFF 所需的情况：

1. **S3 + OAC 源站 → 不用 ORP，或者只转发 `CloudFront-*` header。** OAC 对请求签名（SigV4），转发 viewer Host 会破坏签名（403）。Host 由 CloudFront 自己设为 bucket 域名。函数要读 `CloudFront-Viewer-Country` 这类 header 时，用一个单独的 ORP，只转发这几个 header。如果 Origin Rule 把 `/api/*` 这样的路径转到 S3 以外的主机，这个路径的 behavior 会直接用那台主机做源站，ORP 按第 2、3 条选。如果按路径以外的条件转，比如按请求方法，就列入报告，不转换。
2. **domain 里任一 behavior 需要 CloudFront native headers**（`CloudFront-Viewer-Country`、device 标志等，因为某条规则要读它们）→ 该 domain 的**每个**非 S3 behavior 都挂**自定义 ORP**（`allViewerAndWhitelistCloudFront`）。它转发所有 viewer headers（含 Host），**外加** CloudFront-* native headers。读 native header 的 CFF 无论落在哪个 behavior 都能看到。
3. **否则 → 托管 AllViewer。** 转发所有 viewer headers（含 Host），与 Cloudflare 默认一致。

**Host 覆盖**（Cloudflare Origin Rule）**不**影响这个选择。源站 Host 由 CFF 里的 `cf.updateRequestOrigin({hostHeader})` 设置，这个显式值优先于 ORP 转发的任何 Host（已实测）。规则只改源站域名时，源站收到的仍是访客的 Host，和 Cloudflare 一样。所以同一个 behavior 可以既需要 native headers（→ 自定义 ORP，它也转发 Host），又覆盖 Host，两者不冲突。不存在“Host 覆盖 → 丢弃 viewer Host”的 ORP。旧的 `AllViewerExceptHostHeader` 选择已删除：它会让不匹配的请求无 Host 可用，而且毫无收益，`hostHeader` 本来就优先。

## CDN Pipeline——不能转换的内容

### 不处理的规则类型

| 项目 | 原因 | 替代方案 |
|------|--------|-------------|
| Page Rules (legacy) | Cloudflare 已弃用。先迁移到现代规则类型，再用本工具。 | Cloudflare 迁移指南 |
| Snippets | 跑在 Cloudflare V8 runtime 上的 JavaScript 代码。虽然 Snippets 不能用存储绑定（KV、D1、R2、DO），但可以用 `fetch()`（子请求）、`HTMLRewriter` 和 `request.body`。这些在 CloudFront Functions 中都不可用。只操作 headers、URL 和 cookies 的 Snippets 理论上可以转换，但 Cloudflare 的声明式规则类型（Redirect Rules、Transform Rules 等）已经覆盖这些用例，本工具会转换这些规则。用了 `fetch()`、`HTMLRewriter` 或 body 访问的 Snippets 需要 Lambda@Edge。 | 逐个评估每个 Snippet。简单的 header/URL 逻辑 → CloudFront Functions。`fetch()` 或 `HTMLRewriter` → Lambda@Edge。`request.cf.botManagement` → AWS WAF Bot Control。 |
| Workers | 带完整 Cloudflare 平台绑定（KV、Durable Objects、R2、D1、Queues 等）的 TypeScript/JavaScript。任意业务逻辑，需要理解意图才能重写。 | Lambda@Edge 处理请求/响应。复杂的 Workers 可能需要 CloudFront 后面挂独立 Lambda，或完全重写应用。 |
| URL Normalization | CloudFront 没有这个设置。它在选择 cache behavior 时会自己规范化路径。 | WAF 规则改用 text transformation，见 [WAF 规则里的 URL 路径规范化](#waf-规则里的-url-路径规范化) |
| Managed Transforms（True-Client-IP、删除 `X-Powered-By` 和 security headers 除外） | Cloudflare 专有功能。 | CloudFront 原生等价物（如果有的话） |
| Trace | Cloudflare 专有测试功能。 | CloudWatch Logs、CloudFront real-time logs |

### 可转换规则类型中无法映射的设置

| 设置 | 规则类型 | 原因 | 替代方案 |
|---------|-----------|--------|-------------|
| `ip.src` / `ip.src in` 条件 | Cache Rules、Compression Rules | CloudFront Functions 无法控制缓存或压缩决策 | AWS WAF IP 规则 |
| `ip.src in $list_name`（含 CIDR） | 所有规则类型 | CFF `event.viewer.ip` 是单个 IP，无法做 CIDR 匹配 | AWS WAF IP set + Count action + 自定义 header（见 `migration-report.html` 中的 WAF + Custom Header Pattern） |
| `serve_stale` (SWR/SIE) | Cache Rules | CloudFront cache policy 没有对应项 | Origin `Cache-Control: stale-while-revalidate`（有限支持） |
| `origin_error_page_passthru` | Cache Rules | 需要 Lambda@Edge 拦截 origin 错误 | Lambda@Edge origin-response |
| 自定义错误带**任何** inline content（`content`） | Custom Error Rules | CloudFront 原生 `custom_error_response` 没有 inline body，工具不再生成 CFF+KVS 内联错误页（该路径已退役） | 将错误页面部署为 origin 上的静态文件 + `response_page_path` |
| 自定义错误 + 不支持的状态码 | Custom Error Rules | CloudFront 只支持：400、403、404、405、414、416、500–504 | Lambda@Edge origin-response |
| 自定义错误 + 动态 headers/逻辑 | Custom Error Rules | CFF 和 L@E viewer-response 在 4xx+ 时不执行 | Lambda@Edge origin-response |
| `browser_check` | Configuration | CloudFront 没有对应项 | AWS WAF Bot Control |
| `minify` (HTML/CSS/JS) | Configuration | CloudFront 原生不支持 | Origin 端压缩 |
| `rocket_loader` | Configuration | Cloudflare 专有 JS 优化 | N/A |
| `hotlink_protection` | Configuration | 需要自定义 referer 检查逻辑 | CloudFront Function（viewer-request） |
| Device detection headers (UA regex) | Request Header Transform | CloudFront 提供原生设备检测 | Origin Request Policy + `CloudFront-Is-*-Viewer` headers |
| 含不可映射 CF 变量的动态值 | Request/Response Header Transform | CloudFront Functions 无法计算所有 Cloudflare 表达式 | 手动检查 |
| 非 path 表达式的 Cloud Connector | Cloud Connector | CloudFront cache behaviors 只能按 path pattern 匹配 | 手动配置 origin |
| 不允许/只读的 response headers | Response Header Transform | CloudFront 限制修改某些 headers（`Via`、`X-Amz-Cf-*` 等） | N/A |

### CORS `credentials: true` + 通配符 origin（不转换，报告 NON_CONVERTIBLE）

Cloudflare 规则如果同时设置 `Access-Control-Allow-Origin: *` 和 `Access-Control-Allow-Credentials: true`，本工具不转换，整条规则报告为 `NON_CONVERTIBLE`。

这个组合被 WHATWG Fetch（CORS）标准禁止。带凭证的响应如果 `Access-Control-Allow-Origin` 是 `*`，浏览器会拒绝。注意，拒绝的是浏览器，不是 CloudFront 的 Response Headers Policy。但就算把它生成出来，带凭证的请求也拿不到浏览器能接受的响应。CloudFront 没有忠实的等价配置，所以工具把它列进转换报告，而不是去猜。请在源头修正：改成具体的允许 origin，不要用 `*`；或者由源站返回正确的、按 origin 区分的 CORS 响应。

早期版本试过用 TLD 通配符绕过，把 `*` 换成 `*.com`、`*.net` 等约 60 个 TLD。这个绕过已经删除，因为它会悄悄改变 CORS 语义，不是忠实转换。

### CloudFront Function 大小限制

CloudFront Functions 有 10 KB 的**硬**大小限制，无法通过 Service Quotas 或 AWS Support 提高。viewer 事件只使用 CloudFront Functions。本工具从不为 viewer-request/response 回退到 Lambda@Edge，因为 L@E 会增加延迟和每请求成本，还会改变执行模型。

某域名的 `viewer_request.js` 或 `viewer_response.js` 超过 10 KB 时，工具会先压缩。压缩后仍超限，**整个域名**报告为 `SIZE_EXCEEDED`，交由人工处理，因为 CFF 无法部分部署，request/response 又是一个逻辑单元。工具不会静默丢弃操作，也不会迁移到 Lambda@Edge。你可以简化或拆分该 host 的 Cloudflare 规则，或者删除放不下的规则。`origin_override` 始终留在 CFF 里，用 `cf.updateRequestOrigin`。本工具不生成任何 Lambda@Edge 函数。

### CloudFront 配额限制

配额标注为**软**（可提高）或**硬**（必须重新设计）。软配额在 Service Quotas 里提高。转换报告的每条警告都会标明是哪种，免得你为无法提高的限制去提交请求。

| 资源 | 限制 | 软/硬 | 超出时的处理 |
|----------|-------|-------|---------------------------|
| 每账号 CloudFront Functions 数量 | 100 | 软 | Content-hash 去重自动共享相同 CFF（如 54 域名 → 5 CFF）。去重后检查；仍超限则在转换报告中警告 |
| 每账号 distributions 数量 | 500 | 软 | 警告（每个代理 host 一个 distribution） |
| 每账号 KeyValueStores 数量 | 200 | 软 | KVS 数据相同的域名共用一个 store。去重后仍超限则警告 |
| 每个 distribution 的 cache behaviors | 75 | 软 | 校验报错 + 警告。提高配额或减少 Cloudflare 规则 |
| 每账号自定义 cache/ORP/RHP policy 数量 | 各 20 | 软 | 警告 |
| Cache policy headers / cookies / query strings (whitelist) | 各 10 | 软 | 校验报错 + 警告。通过 Service Quotas 提高配额之前，配置无法部署 |
| Origin request policy headers | 10 | 软 | 警告 |
| 每个 policy 的 query/header/cookie **名称合计长度** | 1024 | 硬 | 警告（无法提高） |
| CloudFront Function 大小 | 10 KB | 硬 | 域名报告 `SIZE_EXCEEDED`（见上） |

### 没有 CloudFront 对应项的 Cloudflare 匹配字段

| 字段 | 原因 |
|-------|--------|
| `cf.edge.server_port`, `cf.zone.name`, `cf.metal.id`, `cf.ray_id` | Cloudflare 专有内部字段 |
| `cf.tls_client_auth.*` | mTLS 证书字段在 CloudFront Functions 中不可用 |
| `ip.src.subdivision_2_iso_code` | CloudFront 只提供一级行政区划 |
| `http.request.timestamp.sec/msec` | 在 CloudFront Functions 中用 `Date.now()` 代替 |

### Regex 限制

CloudFront path patterns 只支持 `*` 和 `?` 通配符，不支持 regex。当 Cloudflare 规则用了 regex/复杂 path 表达式，又无法映射为单个通配符 pattern 时：

- **Cache Rules**（TTL / cache-key 设置）：cache 设置作用于某个具体 behavior 的 cache policy，所以规则的范围必须能用该 behavior 的 path pattern 表达。表达不了的（regex、多字段 AND、取反 path）会记录并报告为 **non-convertible**。
- **其他规则类型**（redirect、rewrite、header transform、cache **bypass**）：在 CloudFront Function 里运行，函数会逐请求计算完整条件。它们落在默认 `"*"` behavior，条件渲染进 CFF JS（基于 `request.uri` 匹配）。regex/复杂 path 仍然有效，只是没有独立的 cache behavior。

CloudFront 按 rewrite 之前的路径选 cache behavior，Cloudflare 的 Cache Rules 看的是 rewrite 之后的路径。如果新路径属于另一个 cache behavior，报告会写出是哪条 rewrite 规则。响应头规则和 Cloudflare 一样，看 rewrite 之后的路径：涉及 rewrite 的，写进 viewer-response 函数。

### 不可转换项的处理方式

不可转换的项目**不会被静默丢弃**。Pipeline 会：
1. 在 IR 中记录每一项，附带 `reason` 字符串
2. 列进 `migration-report.html`，按规则和原因归类，并写明涉及的域名

## WAF Pipeline——不能转换的内容

| 项目 | 原因 | 替代方案 |
|------|--------|-------------|
| Cloudflare Managed Rules (OWASP 等) | 用 AWS WAF 自己的 managed rule groups | AWS Managed Rules for WAF |
| Cloudflare 托管 **List**（`$cf.*`） | Cloudflare 自己维护的 IP 情报，不可导出 | AWS managed rule groups（见下文） |
| API Abuse Detection | Cloudflare 专有 ML 功能 | AWS WAF Bot Control + 自定义规则 |
| SaaS / mTLS 配置 | 架构根本不同 | 需要手动设计 |

### 部分转换的规则

有些 Cloudflare 字段 AWS WAF 没法匹配，比如 `cf.bot_management.*`（`ja3_hash` 和 `ja4` 除外）、`cf.waf.score`、`$cf.*` 托管 List。遇到这些字段，转换器会删掉用到它们的条件，保留规则的其余部分。报告把这类规则列为"部分转换"，并写明删了哪些字段。

删掉条件以后，规则命中的请求就和 Cloudflare 上不一样了。看这个例子：

```
http.host eq "shop.example.com" and cf.bot_management.score lt 30
```

在 Cloudflare 上，它拦的是疑似机器人。转换后只剩 `http.host eq "shop.example.com"`，动作又是 `block`，结果这个域名的所有访客都会被拦。**部署前请逐条检查部分转换的规则。**

下表里 `X` 是被删掉的条件。在 `and` 里面，只要某个括号含有 `X`，整个括号都会删掉。

| Cloudflare 表达式 | AWS 规则的命中范围 |
|---|---|
| `A and X` | 变大，剩下 `A` |
| `A or X` | 变小，剩下 `A` |
| `not (A and X)` | 变小，剩下 `not A` |
| `not (A or X)` | 变大，剩下 `not A` |
| `B and (含 X 的括号)` | 变大，剩下 `B` |
| `not (B and (含 X 的括号))` | 变小，剩下 `not B` |
| 只有 `X` 的限速规则 | 变大，所有 IP 的请求都计数 |
| 只有 `X` 的自定义规则 | 不生成 |

影响取决于规则的动作：

| 动作 | 范围变大 | 范围变小 |
|---|---|---|
| 拦截、challenge | 正常请求被拦或被 challenge | 部分请求拦不住了 |
| skip、allow | 更多请求绕过后面的规则 | 原本放行的请求会走到后面的规则，可能被拦 |
| 限速 | 计数的请求变多，客户端更早触发限速 | 计数的请求变少，客户端更晚触发限速 |
| log | 记录变多，不影响流量 | 记录变少 |

有一个例外：国家集合里的 `T1`（Tor）和 `XX`（未知）在 AWS WAF 上没有对应的国家代码，转换器只删这两个代码，集合里的其他国家保留。报告把这类规则列在 "Converted rules with small differences" 里。

### 整条不转换的规则

只有 AWS 无法匹配的字段才会单独删掉。下面几种情况，整条规则都不转换，并列在报告里：

- 用了 `http.request.full_uri`。Cloudflare 的这个字段包含域名和 query string，AWS WAF 没有对应字段。
- 用了转换器不认识的字段、运算符或函数。请求体字段（`http.request.body.*`）也算在内。
- 表达式解析失败，或者动作在 AWS 上没有对应。
- 限速的计数方式 AWS 做不到，见[会改变的速率限制语义](#会改变的速率限制语义)。

### WAF 规则里的 URL 路径规范化

Cloudflare 默认先规范化路径，再执行规则。AWS WAF 看到的路径基本就是客户端发来的原样，所以只匹配 `/admin` 的规则会漏掉 `/%61dmin`。转换器会读取备份里的 `URL-Normalization.txt`，给路径条件加上对应的 text transformation。`raw.http.request.uri.path` 的条件仍然匹配原始路径。少数特殊路径的结果还是会不同：

- Cloudflare 只解码字母、数字和 `- . _ ~`，AWS WAF 解码所有编码字符。
- AWS WAF 会合并连续的斜杠，Cloudflare 的 `rfc3986` 设置不会。
- 路径以 `/.` 或 `/..` 结尾时，AWS WAF 会去掉最后的斜杠。
- `url_decode(..., "r")` 在 Cloudflare 上反复解码，在 AWS 上只解码一次。
- 要匹配字面的 `%`、`+` 或 `//` 时，只做部分规范化或不做。报告会列出这些规则。

### Cloudflare 托管 List（`$cf.*`）

Cloudflare 提供 5 个**托管 IP List**，也就是它自己维护的 IP 威胁情报源，在表达式里用 `ip.src in $cf.open_proxies` 这样引用。这些 List 仅限 Enterprise，由 Cloudflare 维护，**无法导出**，没法在 AWS 上重建成 IP set。所以用到托管 List 的规则条件不可转换：

| Cloudflare 托管 List | 最接近的 AWS 等价物 |
|----------------------|---------------------|
| `$cf.open_proxies` | Amazon IP reputation list / Anonymous IP list managed rule group |
| `$cf.anonymizer` | Anonymous IP list managed rule group |
| `$cf.vpn` | Anonymous IP list managed rule group |
| `$cf.malware` | Amazon IP reputation list managed rule group |
| `$cf.botnetcc` | Amazon IP reputation list managed rule group |

工具对引用了托管 List 的规则的处理方式：

- 托管 List 条件会从规则里**删掉**，连同上面的 AWS 等价物一起记录在转换报告里，不会被静默保留成空匹配或字面匹配。
- 如果托管 List 只是规则的**一个分支**（如 `... and ip.src in $cf.vpn`），规则其余部分照常转换（这个分支会被删掉，见[部分转换的规则](#部分转换的规则)）。
- 如果它是某条**限速**规则的**全部**条件，限速会保留，但变成无条件（限速永远可转换，只丢失托管 List 的 scope-down）。如果它是某条 **block/challenge** 自定义规则的全部条件，这条规则会被丢弃，相应防护改由生成的 WebACL 已包含的 **Amazon IP reputation** 和 **Anti-DDoS** managed rule group 覆盖。请查看报告，如需更严格的覆盖，部署后再加上 **Anonymous IP list** managed rule group。

### AWS WAF 硬上限与工具的处理方式

AWS 对每个 WebACL 有几项**不可提高**的上限（Service Quotas、Support 都不行）：

| 上限 | 限制 | 工具如何处理 |
|------|------|-------------|
| 每 WebACL 速率规则数 | 10 | 超出的速率规则会移到被引用的 **rule group**（每组 ≤4 条），不计入这 10 条。 |
| 每 WebACL 引用语句数 | 50（IP set + regex set + rule group + **托管规则组**引用都计入） | 超出的 IP set 引用会移到 rule group，WebACL 里每个 group 只算 1 条引用。 |
| 每 WebACL 的 WCU | 5000（2027 年 1 月 31 日前，超过 1500 要额外付费；2027 年 2 月 1 日起不再按 WCU 收费，但超过 2500 要通过 Service Quotas 申请提额） | 根据组装好的模板在本地计算。WebACL 超过 5000 时，工具报告 `STATUS: BLOCKED`。移到 rule group 降不了 WCU，必须简化规则。 |
| 每个 rule group | ≤4 速率规则、≤50 引用、≤5000 WCU | packer 每组填到 ≤4 速率规则 / ≤50 引用、以及 **4500 WCU 预算**（5000 上限减去安全余量），超过就开新组。 |

packer 保留 Cloudflare 固定的阶段顺序（custom → rate → managed），规则移到 rule group 时，会把 label key 改写成正确形式。所以即使配置引用远超 50 个 IP set，默认输出仍是 **2 个 WebACL**，不会再因为 50 引用上限而必须按域名拆分 WebACL。只有某个 WebACL 的 WCU 超过 5000，或者单条规则复杂到一个 rule group 装不下时，才无法部署（`STATUS: BLOCKED`，模板仍会写出供检查）。

### 会改变的速率限制语义

- **`mitigation_timeout`（封禁时长）会丢失。** Cloudflare 可以在触发后固定封禁一段时间。AWS WAF 只在滑动窗口速率持续超限时封禁（速率下降后约 ≤30s 解封）。AWS 没有对应能力，这个字段不会带过来。速率规则本身仍会转换（阈值 + 窗口），只是丢掉固定封禁时长。这个限制针对整个功能，所以写在本文里，生成的报告不会逐条标注。
- **过低的阈值会被放大，不会被丢弃。** AWS 每个评估窗口（{60,120,300,600} 秒）最低速率是 10。Cloudflare 速率低于这个值时，工具按同样的速率换算到更长的窗口，取第一个能达到 10 次的窗口，并向上取整。哪个窗口都达不到 10 次，就用每 600 秒 10 次。这比原来宽松，报告会在这条规则上注明。
- **计数器按 WebACL 实例计数。** 一个 WebACL 挂到 N 个 CloudFront distribution 时，这些 distribution 共享一个计数器（符合 Cloudflare 的 zone-wide 语义）。工具不合并不同的速率规则。如果共享计数器，客户端把请求分散到多个路径时，请求量远低于各规则的阈值就会被限流。
- **部分速率规则整条无法转换（报告为 `NON_CONVERTIBLE`）。** AWS 无法复现速率规则的计数语义时，整条规则列入报告，交由人工重建，不会转换成错误的阈值。有三种情况。`requests_to_origin`：Cloudflare 只计回源、未命中缓存的请求，而 CloudFront 上的 WebACL 在缓存前运行，对所有请求计数，同一阈值会早得多就触发。`counting_expression`：独立计数表达式在 AWS 上没有对应。第三种是 characteristics 不是 `{ip.src, cf.colo.id}` 子集、或不含 `ip.src` 的聚合：header/cookie/path/ASN 等需要 RBR `CUSTOM_KEYS`，只有 `cf.colo.id` 或空集则没有 per-source-IP 键。这些规则会在报告中逐条列出。

## 通用限制

### 需要人工审查

生成的配置在上生产前必须人工审查。重点关注：
- 复杂条件逻辑和正则表达式
- Origin 路由规则（确认后端映射正确）
- Cache TTL 值（确认符合业务需求）
- 安全相关的 headers

### 本工具不配置的功能

- **CloudFront access logging**：涉及 S3 bucket、日志格式、共享还是按域名分等决策，超出迁移范围。
- **Lambda@Edge**：本工具不生成任何 Lambda@Edge 函数。所有逻辑都在 CloudFront Functions 里。确实需要时，比如要修改错误响应，请自己加到生成的 Terraform module 里。
- **带内联内容的自定义错误页**：工具**不**生成 CFF+KVS 错误页（该路径已退役）。CloudFront 原生 `custom_error_response` 能表达 status/path/remap 的 Custom error 规则才会转换，否则报告为 non-convertible（见上面的 Custom Error 行）。
- **DNS 切换**：工具会生成 CloudFront distributions，但不会动 DNS 记录。确认配置没问题后，你自己更新 DNS 指向 CloudFront。

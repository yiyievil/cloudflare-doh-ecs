# Cloudflare DoH ECS

[![badge](https://img.shields.io/badge/Cloudflare-Workers%20Free%20Plan-F38020?logo=cloudflare&logoColor=white)](https://workers.cloudflare.com/) [![badge](https://img.shields.io/badge/Protocol-RFC%208484%20%7C%207871%20%7C%209460-2563EB)](#核心特性) [![badge](https://img.shields.io/badge/TypeScript-Strict-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/) [![badge](https://img.shields.io/badge/License-MIT-10B981.svg)](LICENSE)

面向 **Cloudflare Workers Free Plan（10 ms CPU / 128 MB 内存红线）** 深度重构的高性能、安全加固型 **DNS-over-HTTPS (DoH)** 网关。支持国内外智能分流、**CI 直推 KV 零 Worker CPU 广告拦截**、**防伪造 ECS 就近调度**、**ECH（HTTPS/SVCB）完整保留**、**150 ms 主备对冲 + Singleflight + 有界真 LRU / SWR**，以及网关级抗滥用与隐私观测。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/yiyievil/cloudflare-doh-ecs)

> **关于项目演进**：本仓库早期由 [`Akiiia/cloudflare-doh-ecs`](https://github.com/Akiiia/cloudflare-doh-ecs) 分叉起步，现已围绕 Free Plan 极限性能、外部 CI→KV 原子同步、ECS/ECH 协议边界、网关抗滥用与 CI 供应链安全完成架构级重写，与上游已不再是同一套实现。

---

## 核心特性

### 1. Workers Free Plan 极限性能设计（10 ms CPU 预算内）

- **零扫描国内规则表**：`rules:active` 在 KV manifest 中持久化 `index` 与 `previousIndex` 区域边界，冷启动与版本回退均跳过 1.4 MB 全量扫描，直接通过首字节桶二分查表。
- **0 ms Worker CPU 广告同步（`ADBLOCK_SYNC_MODE=external`）**：每日规则拉取、规范化、父子域剪枝、排序与写入 `RULES_KV` 全部在 GitHub Actions 离线完成；Worker 侧不下载、不解析、不写库，冷启动仅校验字节数并建立 38 个首字节桶索引，单次查询微秒级完成。
- **低延迟与高并发收口**：
  - **150 ms 主备对冲**：主上游 150 ms 未应答自动并发拉起同组备用上游，先到有效应答胜出（每个上游独立 2 s 超时）。
  - **Singleflight 并发合并**：同一缓存键的瞬时并发回源只打一次上游，各请求独立回填 DNS Transaction ID。
  - **有界真 LRU + 30 分钟 SWR**：内存缓存硬上限 **4,096 条 / 单条 ≤ 4 KiB / 总计 ≤ 8 MiB**，遵循上游最小 TTL（30 s – 30 min），过期后 30 分钟内立即返回旧值并后台刷新。

### 2. 智能 ECS 与 ECH 保护

- **防伪造源 IP 信任链**：优先信任 Cloudflare 边缘注入的 `CF-Connecting-IP`，彻底杜绝伪造 `X-Forwarded-For` 污染 ECS 与缓存；仅在无 `CF-Connecting-IP`（如本地开发）时回退 `X-Forwarded-For`。
- **严格子网脱敏**：默认强制掩码为 **IPv4 `/24`**、**IPv6 `/48`**，不向上游泄露客户端完整真实 IP。
- **国内外双向 ECS 策略**：
  - **国内域名**：当请求经境外代理到达 Worker（`country !== "CN"`）且配置了 `DOMESTIC_ECS_FALLBACK` 时，自动注入用户本地运营商公网 IP 对应的 `/24`（或 `/48`）子网，避免国内 CDN 舍近求远。
  - **海外域名**：当客户端从中国大陆直连 Worker（`country === "CN"`）时，不注入大陆 ECS 并剥离客户端自带 ECS，避免海外 CDN 被错误调度回大陆。
  - 缓存键严格绑定实际生效的 ECS 视角，直连、代理兜底与无 ECS 响应互不串扰。
- **ECH 参数完整保留**：默认开启 `ECH_GLOBAL_HTTPS=true`，将 `HTTPS` / `SVCB`（Type 64/65）查询直接路由至海外上游（仍在广告拦截之后执行），防止国内上游剥离或缺失 ECH 配置；`rewriteEcs` 支持任意位置的 EDNS0 OPT 记录重写。

### 3. 三源广告拦截与伪装链净化

- **三源离线聚合**：GitHub Actions 每日 UTC 02:30 聚合 [anti-AD](https://anti-ad.net/) + [AWAvenue](https://github.com/TG-Twilight/AWAvenue-Ads-Rule) + [hagezi Pro](https://github.com/hagezi/dns-blocklists)，自动执行白名单剔除、父子域剪枝、禁止单标签 TLD 与字节序排序。
- **规则隔离与原子推送**：上游 `@@` 例外规则与仓库 `config/adblock-extra.txt` 严格隔离，防止上游误放行覆盖手动补充的精准广告端点；推送前校验最小条目阈值，写入 KV 后通过 **5 s 前置等待 + 100 s 退避回读**跨过 Cloudflare KV 60 s 404 负缓存窗口，校验 SHA-256 通过后再原子切换指针。
- **伪装链复查**：对上游应答中的每一级 `CNAME` 以及 `HTTPS` / `SVCB` 的 AliasMode 目标域名再次执行黑白名单校验。
- **灵活拦截模式（`ADBLOCK_RESPONSE`）**：默认 `zeroip`（`A` → `0.0.0.0`，`AAAA` → `::`，其余返回空 `NOERROR`），可选 `nxdomain`（附 RFC 2308 SOA 负缓存）或 `empty`。

### 4. 网关抗滥用、观测安全与供应链加固

- **查询类型与路径收敛**：直接拒绝高危放大/探测查询 `ANY (255)`、`AXFR (252)`、`IXFR (251)` 并返回 `RCODE=5 (REFUSED)`；所有非 `DOH_PATH` 路径返回空体 `404`（不暴露服务端点提示）；默认 `workers_dev: false`。
- **私有缓存头规范**：DoH 响应统一返回 `Cache-Control: private, max-age=<剩余TTL>`（错误与拒绝响应为 `no-store`），防止共享代理层串缓存。
- **加固型 `/stats` 观测**：仅接受请求头鉴权（`X-Stats-Token` 或 `Authorization: Bearer <token>`）并做常量时间比对，彻底禁用 URL `?token=` 传参（返回 `404`）；按天聚合查询总数、拦截数、缓存命中率、上游平均延迟与 Top 50 拦截域，数据保留 **14 天**并按 40 键分批并发读取（避免触发 Workers 50 subrequest 上限），不记录原始查询域名与客户端 IP。
- **CI 供应链安全**：GitHub Actions 依赖全部锁定完整 Commit SHA；`CLOUDFLARE_API_TOKEN` 仅注入至直推 KV 单步，遵循最小权限原则。

---

## 与原上游的核心差异

| 维度 | 原上游早期实现 | 本项目当前架构 |
| :--- | :--- | :--- |
| **广告列表同步** | Worker 在线下载 + 解析写 KV（易触 10 ms CPU 上限） | `ADBLOCK_SYNC_MODE=external`，Actions 离线构建 + 直推 KV + 跨 60 s 负缓存回读校验，Worker CPU = 0 ms |
| **冷启动与查表** | 规则表全量扫描 / 全文哈希 | 国内表持久化 `index` + `previousIndex`；广告表仅验字节数 + 38 首字节桶二分 |
| **缓存与并发** | 基础 FIFO / 无并发合并 | 有界真 LRU（4096 条 / 8 MiB）+ Singleflight + 30 min SWR + 150 ms 主备对冲 |
| **ECS 与 ECH** | 优先信 `X-Forwarded-For`；无独立 ECH 路由 | 严格优先 `CF-Connecting-IP` 防伪造；IPv4 `/24` & IPv6 `/48`；`DOMESTIC_ECS_FALLBACK`；`ECH_GLOBAL_HTTPS=true` |
| **抗滥用与隐私** | 根路径明文提示；`/stats?token=` URL 传参 | 非 DoH 路径空 `404`；拒绝 `ANY`/`AXFR`/`IXFR`；`Cache-Control: private`；`/stats` 仅 Header 常量时间鉴权 + 14 天留存 |
| **CI 供应链安全** | Tag 引用 Actions；无单标签/最小条目门禁 | Actions 锁定 Commit SHA；禁止单标签 TLD；最小条目门禁；隔离上游 `@@`；Token 单步收敛 |

---

## 架构概览

```mermaid
flowchart LR
C["客户端 (Crysta / Mihomo / 浏览器)"] -->|"POST/GET /doh (RFC 8484)"| W["Worker 入口 & 抗滥用校验"]
W -->|"ANY/AXFR/IXFR"| R1["REFUSED (no-store)"]
W -->|"域名 + CNAME/HTTPS 检查"| AB["内存广告索引 (38 首字节桶)"]
AB -->|"命中"| R2["zeroip / nxdomain / empty"]
AB -->|"放行"| LRU["真 LRU + SWR + Singleflight"]
LRU -->|"未命中"| RT["分流 (ECH HTTPS / 国内表 / 海外)"]
RT -->|"ECS 脱敏 / DOMESTIC_ECS_FALLBACK"| UP["150ms 主备对冲上游"]
UP -->|"AliDNS / DNSPod · Google / CF"| W
GHA["GitHub Actions (每日 UTC 02:30)"] -->|"三源聚合 + 剪枝 + 门禁校验"| KV["Cloudflare RULES_KV (原子切换)"]
KV -.->|"冷启动零解析加载"| AB
```

---

## 快速部署

### 1. 部署 Worker 与 KV

点击页面顶部 **Deploy to Cloudflare** 按钮，授权 Cloudflare 连接你的仓库即可自动创建 Worker、绑定 `RULES_KV` 与每日国内规则 Cron（`17 3 * * *`）。

> 建议绑定自有自定义域名（项目默认 `workers_dev: false`），DoH 端点为：
>
> ```text
> https://<你的域名>/doh
> ```

### 2. 配置 GitHub Actions 直推 KV（推荐）

在仓库 **Settings → Secrets and variables → Actions** 中添加以下 Secrets，开启零 Worker CPU 的每日广告列表同步：

| Secret 名称 | 是否必填 | 说明 |
| :--- | :--- | :--- |
| `CLOUDFLARE_API_TOKEN` | 必填 | 仅需 `Account · Workers KV Storage · Edit` 最小权限 |
| `CLOUDFLARE_ACCOUNT_ID` | 必填 | Cloudflare 控制台 Account ID |
| `CLOUDFLARE_KV_NAMESPACE_ID` | 可选 | 留空时自动从 `wrangler.jsonc` 读取 `RULES_KV` 的 `id` |

未配置上述 Secrets 时，工作流会自动跳过直推步骤，可改将 `ADBLOCK_SYNC_MODE` 设为 `worker` 回退至 Release 资产拉取模式。

---

## 环境变量配置

全部变量均可在 `wrangler.jsonc` 的 `vars` 或 Cloudflare Dashboard 中配置（敏感项 `STATS_TOKEN` 请通过 Secret 注入）：

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `DOH_PATH` | `/doh` | DoH 服务路径；其他路径统一返回空 `404` |
| `DOMESTIC_DOH_URL` | `https://dns.alidns.com/dns-query` | 国内主上游 |
| `DOMESTIC_FALLBACK_DOH_URL` | `https://doh.pub/dns-query` | 国内备用上游（150 ms 对冲 / 故障回退） |
| `DOMESTIC_ECS_FALLBACK` | （空） | 境外代理访问国内域名时的兜底公网 IP（仅接受单个合法公网 IPv4/IPv6，按 `/24` 或 `/48` 归一化） |
| `GLOBAL_DOH_URL` | `https://dns.google/dns-query` | 海外主上游 |
| `GLOBAL_FALLBACK_DOH_URL` | `https://cloudflare-dns.com/dns-query` | 海外备用上游（150 ms 对冲 / 故障回退） |
| `ECH_GLOBAL_HTTPS` | `true` | `HTTPS` / `SVCB` (Type 64/65) 直接走海外上游以保留完整 ECH 参数 |
| `FORCE_DOMESTIC_DOMAINS` | （空） | 强制走国内上游的额外域名列表（空格/逗号/分号分隔，替代硬编码） |
| `ADBLOCK_ENABLED` | `true` | 是否开启广告/追踪拦截 |
| `ADBLOCK_LIST_URL` | 本仓库 `adlist-latest` Release 资产 | `worker` 同步模式下的规则拉取地址 |
| `ADBLOCK_PREBUILT` | `true` | 信任 CI 预构建的规范化有序列表，跳过运行期解析链 |
| `ADBLOCK_SYNC_MODE` | `external` | `external`（Actions 直推 KV，Worker 只读）或 `worker`（Worker 自更新） |
| `ADBLOCK_EXTRA_BLOCKLIST` | （空） | 运行期额外黑名单域名（空格/逗号分隔） |
| `ADBLOCK_ALLOWLIST` | （空） | 运行期白名单（父域及全子域放行），与 KV 键 `adlist:allowlist` 合并生效 |
| `ADBLOCK_RESPONSE` | `zeroip` | 拦截响应模式：`zeroip` / `nxdomain` / `empty` |
| `STATS_TOKEN` | （空，Secret） | 启用 `/stats` 观测接口的鉴权密钥；未配置时 `/stats` 返回 `404` |

> 国内域名分流规则来源于 [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) 的 `direct-list.txt`，由 Worker Cron 每日自动更新。

---

## 观测统计（`/stats`）

配置 `STATS_TOKEN` Secret 后，必须通过 HTTP Header 鉴权访问（**不支持** URL `?token=` 传参）：

```bash
curl -H "X-Stats-Token: <你的STATS_TOKEN>" https://<你的域名>/stats
# 或 curl -H "Authorization: Bearer <你的STATS_TOKEN>" https://<你的域名>/stats

```

返回内容包含近 **14 天**按天聚合的查询总数、拦截总数、缓存命中率、上游平均延迟及 Top 50 拦截域名，不记录原始域名日志与客户端 IP。

---

## 自定义拦截规则与客户端协同


- **构建期自定义规则**：
  - `config/adblock-extra.txt`：追加高确定性精准广告端点（支持纯域名、`||domain^`、`0.0.0.0 domain`），不会被上游 `@@` 例外覆盖。
  - `config/adblock-allowlist.txt`：构建期精确白名单，优先于全部黑名单源。
- **Mihomo 内核客户端配置（如 Crysta 等）**：
  - `config/doh-only.yaml` 与 `config/override.yaml` 提供 Mihomo 内核客户端的 DNS 与分流覆写参考：国内域名可直连运营商/国内 DoH 或经本 DoH 配合 `DOMESTIC_ECS_FALLBACK` 就近解析，海外域名走本 DoH 净化或在代理出口远程解析，避免客户端与 DoH 侧产生双重分流冲突。

---

## 本地开发与校验

需要 **Node.js 20+**（CI 使用 Node.js 22）：

```bash
npm install
npm run typecheck
npm test
npm run deploy:dry-run

```

离线构建广告列表（三源聚合 + 白名单剔除 + 父子域剪枝 + 排序）：

```bash
node scripts/build-adlist.mjs dist/adlist.txt

```

联网端到端测试（拉取真实列表，默认跳过）：

```bash
RUN_NET_TESTS=1 npx vitest run test/adlist.real.test.ts

```

> **提示**：`npm run deploy:dry-run` 仅做打包而不执行 Workers 运行时校验。请勿在模块顶层（global scope）放置异步 I/O、定时器或随机生成调用，否则部署会触发 `code: 10021`。建议在改动涉及顶层初始化时用 `npx wrangler dev --local` 实测验证。

---

## 起源与致谢

- 早期代码基线源自 [`Akiiia/cloudflare-doh-ecs`](https://github.com/Akiiia/cloudflare-doh-ecs)，感谢原作者的初始构想与开源分享。
- 规则数据致谢：[Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)、[anti-AD](https://anti-ad.net/)、[AWAvenue-Ads-Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)、[hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists)。

## License

[MIT](LICENSE)

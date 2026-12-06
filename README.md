# Cloudflare DoH ECS

一个部署在 Cloudflare Workers 上的 DNS-over-HTTPS 服务，支持国内外域名分流、广告拦截、ECS 和上游故障回退。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Akiiia/cloudflare-doh-ecs)

## 相关链接

- [LINUX DO 社区发布帖](https://linux.do/t/topic/2665830)：项目介绍、部署教程与交流讨论。

## 功能

- 支持 RFC 8484 DoH GET 和 POST 请求
- 国内域名使用 AliDNS，失败后回退腾讯 DNSPod
- 其他域名使用 Google DNS，失败后回退 Cloudflare DNS
- 默认启用 ECS：IPv4 固定使用 `/24`，IPv6 固定使用 `/48`
- 国内域名支持境外代理兜底 ECS；海外域名在大陆直连时不注入大陆 ECS
- 国内域名规则通过 Workers KV 和 Cron Trigger 自动更新
- 广告/追踪域名拦截：CI 离线聚合 [anti-AD](https://anti-ad.net/) + [AWAvenue](https://github.com/TG-Twilight/AWAvenue-Ads-Rule) + [hagezi Pro](https://github.com/hagezi/dns-blocklists) 三源，
  每日发布到 Release 资产，Worker 只负责下载与查表（首字节桶索引 + 桶内二分），
  白名单豁免、CNAME / SVCB / HTTPS 伪装链检查、可配置拦截响应（NXDOMAIN / 0.0.0.0 / NOERROR 空）
- 解析加速：上游对冲请求（主路 150ms 未应答即启动备路，先到先用）、
  Singleflight 合并同键并发回源（App 启动瞬间只打一次上游）、
  真 LRU 内存缓存（热点域名不被 FIFO 误逐）、
  SWR 过期缓存（过期后立即用旧值应答并后台刷新， stale 窗口 30 分钟）、
  缓存时长遵循上游 TTL（30 秒 – 30 分钟）
- 查询与拦截效果统计（可选，见 `/stats`），含上游平均延迟与缓存命中率
- 不记录完整查询域名和客户端 IP

## 部署

点击上方 **Deploy to Cloudflare** 按钮，授权 Cloudflare 访问 GitHub。系统会复制项目模板，并在你的 GitHub 账户下创建一个独立的部署仓库。
Cloudflare 会通过该仓库自动创建并部署 Worker、KV 命名空间以及每日规则更新任务。

部署完成后打开详情页-域-启用

DoH 地址：

```text
https://<你的 Worker 域名>/doh
```

首次查询会自动下载并初始化国内域名规则与广告拦截列表（约 5 MB，仅该次查询稍慢）。
每日 Cron 会同时更新国内域名规则和广告拦截列表。

## 广告拦截

- **数据源**：三源离线聚合，由 GitHub Actions 每天 UTC 02:30 重建并覆盖 Release 资产 `adlist-latest`
  （早于 Worker 的 03:17 Cron，Worker 拉到的永远是当天版本）：

  | 源 | 特点 |
  |---|---|
  | [anti-AD](https://anti-ad.net/domains.txt) | 国内外混合，国内 App 广告覆盖好，自带防误伤治理 |
  | [AWAvenue](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)（hosts） | 国内开屏 / 信息流广告 |
  | [hagezi Pro](https://github.com/hagezi/dns-blocklists)（adblock） | 海外追踪域名覆盖广 |

  构建时做白名单剔除与父子域剪枝（父域已在表中就删掉全部子域，拦截语义不变），
  产物按字节序严格排序，KV 中原子切换版本并保留上一版回滚。
- **构建时做重活，运行时不解析**：`ADBLOCK_PREBUILT=true` 时 Worker 信任离线产物
  （已规范化、已剪枝、已排序），只做 O(1) 形态检查（非 HTML 页、首末行合法、首行 < 末行）
  + sha256 完整性校验，跳过整条解析链；配置了 `ADBLOCK_EXTRA_BLOCKLIST` 会自动回退到完整合并路径。
- **规则更新交给 CI（`ADBLOCK_SYNC_MODE=external`）**：Actions 构建完成后用
  `scripts/push-adlist-kv.mjs` 直接写进 KV（含回读校验与 manifest 原子切换），
  Worker 既不下载也不在 Cron 里改库，广告更新 CPU 为 0；
  冷启动只校验字节数，不再对 5 MB 正文算 sha256（完整性已由 CI 回读核对）。
  需要两个仓库 Secrets：`CLOUDFLARE_API_TOKEN`（Workers KV Storage:Edit）与
  `CLOUDFLARE_ACCOUNT_ID`；`CLOUDFLARE_KV_NAMESPACE_ID` 可选，缺省从 `wrangler.jsonc` 读。
  Secrets 未配置时该步骤自动跳过，退回 Release 资产 + Worker 自更新的旧路径。
- **匹配语义**：查询域名或其任意父后缀命中即拦截；白名单优先于黑名单；
  单标签 TLD 不查表，首字节桶为空直接跳过。
- **伪装链**：上游应答里每一级 CNAME，以及 SVCB / HTTPS（Type 64/65）的 AliasMode
  目标域名都会再次核对黑/白名单，专治追踪域名借品牌域名伪装。
- **拦截响应**（`ADBLOCK_RESPONSE`）：
  - `zeroip`（默认）：A 查询返回 `0.0.0.0`、AAAA 返回 `::`（其余类型返回 NOERROR 空），对反复重试的 App 广告 SDK 更平顺；
  - `nxdomain`：返回 NXDOMAIN 并附带 RFC 2308 负缓存 SOA，让客户端/OS 自己记住拦截结论；
  - `empty`：一律返回 NOERROR 空 answer。
- **缓存**：拦截结论与其 `Cache-Control: max-age=300` 一起进内存缓存，
  同一伪装域名不会反复触发上游 RTT；拦截表版本变更时旧缓存立即作废。
- **自定义**：
  - `config/adblock-extra.txt`：构建期追加黑名单（可提交进仓库，进版本管理）；
  - `config/adblock-allowlist.txt`：构建期白名单，优先于所有黑名单源；
  - `ADBLOCK_EXTRA_BLOCKLIST`：运行期追加拦截域名（空格/逗号分隔），随每日更新一并入库；
  - `ADBLOCK_ALLOWLIST`：环境变量白名单；也可在 KV 写入 `adlist:allowlist` 键（同样格式），两者合并生效；
  - `ADBLOCK_ENABLED=false` 一键关闭拦截。
- **效果可观测**：设置 `STATS_TOKEN` 后访问 `https://<你的 Worker 域名>/stats?token=<STATS_TOKEN>`，
  返回查询总数、拦截总数、缓存命中率、上游平均延迟与拦截次数 Top 50 域名
  （按天聚合，仅保留 31 天，不落原始查询日志）。

## 客户端配置

`config/` 目录提供 Sparkle / FlClash（mihomo 内核）覆写文件：

- `doh-only.yaml`：**国内域名直连阿里/腾讯 DoH**（解析最快、家宽 ECS 节点最准），
  国外域名走自建 DoH（代理出口视角 + 净化）；请配合 `override.yaml` 使用，
  由其规则层在连接层拦截国内广告；
- `override.yaml`：整体分流 + anti-AD / AWAvenue / category-ads-all 三层 Clash 规则集，
  广告动作 `REJECT-DROP`（直接丢包，不给 SDK 快速重试的机会）。

进一步提速（可选）：把客户端切到 fake-ip 模式并开启域名嗅探，
国外域名改为在代理出口远程解析，CDN 亲和性最优；自建 DoH 只负责国内与净化兜底。

## 默认上游

| 分组 | 主上游 | 备用上游 |
|---|---|---|
| 国内域名 | AliDNS | 腾讯 DNSPod |
| 其他域名 | Google DNS | Cloudflare DNS |

主上游出现网络错误、超时、异常响应或 DNS `SERVFAIL` 时启用同组备用上游；
主路超过 150ms 未应答时两路并行对冲，先到的有效答案获胜；不会在国内和国外分组之间回退。
`ECH_GLOBAL_HTTPS=true`（默认）时，SVCB/HTTPS（Type 64/65）查询直接走 global 上游以保留完整 ECH 参数，跳过国内表查询；设为 `false` 时回退原有国内分流。广告拦截仍在分流之前执行。

## 配置

所有配置都有默认值，一键部署时无需修改。

| 变量 | 默认值 |
|---|---|
| `DOH_PATH` | `/doh` |
| `DOMESTIC_DOH_URL` | `https://dns.alidns.com/dns-query` |
| `DOMESTIC_FALLBACK_DOH_URL` | `https://doh.pub/dns-query` |
| `DOMESTIC_ECS_FALLBACK` | （空；填单个公网 IPv4/IPv6 地址） |
| `GLOBAL_DOH_URL` | `https://dns.google/dns-query` |
| `GLOBAL_FALLBACK_DOH_URL` | `https://cloudflare-dns.com/dns-query` |
| `ECH_GLOBAL_HTTPS` | `true`（SVCB/HTTPS 走 global 上游；支持 `true/1/on` 与 `false/0/off`） |
| `ADBLOCK_ENABLED` | `true` |
| `ADBLOCK_LIST_URL` | `https://github.com/yiyievil/cloudflare-doh-ecs/releases/download/adlist-latest/adlist.txt` |
| `ADBLOCK_PREBUILT` | `true`（信任离线产物，跳过 Worker 侧解析链） |
| `ADBLOCK_SYNC_MODE` | `external`（规则由 Actions 直推 KV，Worker 只读不写；改成 `worker` 回到自更新） |
| `ADBLOCK_EXTRA_BLOCKLIST` | （空） |
| `ADBLOCK_ALLOWLIST` | （空） |
| `ADBLOCK_RESPONSE` | `zeroip` |
| `STATS_TOKEN` | （空，不开启则 `/stats` 返回 404） |

国内域名规则来自 [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) 的 `direct-list.txt`，每天自动更新。

## 注意
- 部分受限网络环境无法访问 .workers.dev 域名，需绑定自有域名或另外使用 CDN 以达到加速访问目的。
- ECS 地址优先取自 `X-Forwarded-For` 中最左侧的合法公网 IP；没有有效地址时回退到 `CF-Connecting-IP`，并自动掩码为 IPv4 `/24` 或 IPv6 `/48`。DNS 请求经代理转发时该地址是代理出口 IP：
  - **国内域名**：若 Cloudflare 请求国家码非 `CN` 且配置了 `DOMESTIC_ECS_FALLBACK`，改用该公网 IP 的 `/24`（IPv4）或 `/48`（IPv6）子网，让国内 CDN 按用户所在城市运营商网段就近调度；未配置或国家码为 `CN` 时使用客户端真实地址。兜底值请填用户本地的公网 IP（例如家宽出口），私网/保留地址会被配置校验拒绝。
  - **海外域名**：若请求国家码为 `CN`（客户端直连 DoH），不向海外上游注入大陆 ECS，并清除客户端自带的 ECS，避免海外 CDN 把节点调度回大陆；其他情况沿用客户端地址，代理出口视角正好匹配海外流量。
  - 缓存键包含实际生效的 ECS 视角，兜底网段、直连网段与不注入 ECS 的请求互不污染；缓存命中路径不增加上游查询，解析速度不受影响。
- DNS 响应缓存的键覆盖完整 question 与 ECS 子网，缓存时长取上游应答的最小 TTL（限制在 30 秒 – 30 分钟）；条目过期后 30 分钟内可 stale-while-revalidate：立即用旧值应答并后台刷新。缓存命中会刷新 LRU 活跃序；同一缓存键的并发回源由 Singleflight 合并，各请求只替换自己的 DNS 事务 ID。
- 国内域名表在 manifest 中持久化区域边界 `index`，冷启动直接复用合法边界并按首字节桶二分，跳过 1.4 MB 全量扫描；旧 manifest 无 `index` 时自动回退扫描，并在内容未变时补写一次。
- 广告列表的首次引导与每日更新需一次性处理约 26 万条域名（约 5 MB）；若触发套餐 CPU 限制导致失败，会自动退避重试，已入库的列表继续生效，不影响正常拦截。查询路径仅做 sha256 完整性校验与桶内二分，单次命中约 1–4 微秒；首字节桶索引在建表时一次算好，38 次二分下界定位，算法本体耗时约 0.1 ms（首次调用含 JIT 预热约 1 ms）。
- 每个上游超时为 2 秒；对冲并行下，最坏等待约 2 秒。
- DNS 层拦截无法覆盖"广告与正文同域名"的场景（如部分信息流广告），这类需浏览器级（uBlock）或网关级方案补充。
- 本项目不提供公共 DNS 服务的滥用防护，公开部署时建议配合 Cloudflare WAF 或限速规则。

## 本地开发

需要 Node.js 20 或更高版本。

```bash
npm install
npm run typecheck
npm test
npm run deploy:dry-run
```

离线重建拦截列表（三源聚合 + 剪枝 + 排序，产物可直接喂给 Worker）：

```bash
node scripts/build-adlist.mjs dist/adlist.txt
# 换源：
ADLIST_SOURCES="https://a/list.txt,https://b/list.txt" node scripts/build-adlist.mjs dist/adlist.txt
```

联网端到端验证（下载真实 anti-AD 列表，默认跳过）：

```bash
RUN_NET_TESTS=1 npx vitest run test/adlist.real.test.ts
```

### 一个 dry-run 查不出来的坑

`npm run deploy:dry-run` 只做打包，**不做 Workers 的运行时校验**。如果模块顶层（global scope）
执行了异步 I/O、定时器或随机值，本地全绿、一上传就报：

```
Disallowed operation called within global scope ... [code: 10021]
```

这类调用必须挪进 handler（或改成 handler 里首次使用时的惰性初始化）。
部署前想提前发现，用 `npx wrangler dev --local` 真跑一次 workerd 比 dry-run 靠谱。

## 许可证

MIT

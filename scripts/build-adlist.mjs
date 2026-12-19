#!/usr/bin/env node
// 离线广告拦截列表聚合器（零依赖，Node 18+ 原生 fetch）。
//
// 把多个互补的拦截源拉到本地做解析、白名单剔除、父子域剪枝与排序，
// 产出一份「严格字节序递增」的纯域名列表供 Worker 直接用二分查找。
// 所有重活都在 CI 里跑完，Worker 运行期只剩一次 sha256 校验 + 桶内二分，
// 这也是本项目能"高拦截率、零解析降速"的前提。
//
// 用法：
//   node scripts/build-adlist.mjs [输出路径]        # 默认 dist/adlist.txt
//   ADLIST_SOURCES="https://a/1.txt,https://b/2.txt" node scripts/build-adlist.mjs
//
// 可选输入：
//   config/adblock-extra.txt      追加黑名单（每行一个域名，支持注释）
//   config/adblock-allowlist.txt  白名单，最终从黑名单里剔除
//
// 注意：这里的解析 / 剪枝语义必须与 src/adlist.ts 保持一致，
// 否则 Worker 端入库校验（inspectAdData）会拒绝这份数据。

import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const MAX_BYTES = 16 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 60_000;
const FETCH_ATTEMPTS = 2;
const USER_AGENT = "cloudflare-doh-ecs-adlist-builder (+https://github.com/yiyievil/cloudflare-doh-ecs)";

const DEFAULT_SOURCES = [
  // 国内外混合、自带防误伤治理，国内 App 广告覆盖好
  "https://anti-ad.net/domains.txt",
  // AWAvenue 秋风广告规则（hosts 形态，对国内 App / 开屏广告有效）
  "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-hosts.txt",
  // hagezi Pro（adblock 形态，海外追踪域名覆盖广）
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
];

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");

const HOSTS_SKIP_NAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "local",
  "broadcasthost",
  "ip6-localhost",
  "ip6-loopback",
  "ip6-localnet",
  "ip6-mcastprefix",
  "ip6-allnodes",
  "ip6-allrouters",
  "ip6-allhosts"
]);

const SINK_TOKENS = new Set([
  "0.0.0.0",
  "127.0.0.1",
  "::",
  "::1",
  "0:0:0:0:0:0:0:1",
  "255.255.255.255"
]);

function isDomainByte(value) {
  return (
    value === 0x2d ||
    value === 0x2e ||
    value === 0x5f ||
    (value >= 0x30 && value <= 0x39) ||
    (value >= 0x61 && value <= 0x7a)
  );
}

function normalizeDomain(value) {
  const domain = value.trim().toLowerCase().replace(/\.$/, "");
  if (domain.length === 0 || domain.length > 253 || !domain.includes(".")) return null;
  let previousDot = true;
  for (let i = 0; i < domain.length; i += 1) {
    const c = domain.charCodeAt(i);
    if (c === 46) {
      if (previousDot) return null;
      previousDot = true;
    } else if (isDomainByte(c)) {
      previousDot = false;
    } else {
      return null;
    }
  }
  if (previousDot) return null;
  return domain;
}

function isIpToken(token) {
  if (SINK_TOKENS.has(token)) return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(token)) return true;
  return token.includes(":");
}

function stripWildcardPrefix(value) {
  return value.startsWith("*.") ? value.slice(2) : value;
}

// 单行解析 → { allow, domains } 或 null。
// 支持：纯域名 / ||domain^ / ||domain^$important / @@||domain^ / hosts(0.0.0.0|127.0.0.1)
function parseListLine(raw) {
  let line = raw.trim();
  if (line.length === 0) return null;
  if (line.startsWith("#") || line.startsWith("!")) return null;
  const hash = line.indexOf("#");
  if (hash >= 0) line = line.slice(0, hash).trim();
  if (line.length === 0) return null;

  let allow = false;
  if (line.startsWith("@@")) {
    allow = true;
    line = line.slice(2).trim();
    if (line.length === 0) return null;
  }

  if (line.startsWith("||")) {
    const body = line.slice(2);
    let end = body.length;
    for (let i = 0; i < body.length; i += 1) {
      const c = body.charCodeAt(i);
      if (c === 0x5e || c === 0x24 || c === 0x2f || c === 0x7c) {
        end = i;
        break;
      }
    }
    const domain = normalizeDomain(stripWildcardPrefix(body.slice(0, end)));
    return domain === null ? null : { allow, domains: [domain] };
  }

  if (/\s/.test(line)) {
    const parts = line.split(/\s+/);
    const head = parts[0] ?? "";
    if (!isIpToken(head)) return null;
    const domains = [];
    for (let i = 1; i < parts.length; i += 1) {
      const token = stripWildcardPrefix(parts[i] ?? "");
      if (token.length === 0 || HOSTS_SKIP_NAMES.has(token.toLowerCase())) continue;
      const domain = normalizeDomain(token);
      if (domain !== null) domains.push(domain);
    }
    return domains.length === 0 ? null : { allow, domains };
  }

  if (isIpToken(line)) return null;
  const domain = normalizeDomain(stripWildcardPrefix(line));
  return domain === null ? null : { allow, domains: [domain] };
}

// 父域已在集合中时，其所有子域都是冗余条目（拦截本身是后缀匹配）。
export function pruneRedundantSubdomains(domains) {
  const set = new Set(domains);
  const kept = [];
  for (const domain of set) {
    let redundant = false;
    let dot = domain.indexOf(".");
    while (dot > 0) {
      if (set.has(domain.slice(dot + 1))) {
        redundant = true;
        break;
      }
      dot = domain.indexOf(".", dot + 1);
    }
    if (!redundant) kept.push(domain);
  }
  return kept.sort();
}

function resolveSources() {
  const raw = process.env.ADLIST_SOURCES;
  if (raw === undefined || raw.trim() === "") return [...DEFAULT_SOURCES];
  const sources = raw
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  if (sources.length === 0) throw new Error("ADLIST_SOURCES 为空");
  return sources;
}

async function readOptionalText(path) {
  try {
    return await readFile(path, "utf8");
  } catch (error) {
    if (error && error.code === "ENOENT") return null;
    throw error;
  }
}

async function fetchSource(url) {
  let lastError;
  for (let attempt = 1; attempt <= FETCH_ATTEMPTS; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      const response = await fetch(url, {
        redirect: "follow",
        signal: controller.signal,
        headers: { "user-agent": USER_AGENT, accept: "text/plain, */*" }
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      if (response.url !== "" && !response.url.startsWith("https://")) {
        throw new Error(`重定向被降级至非 HTTPS 地址：${response.url}`);
      }
      const type = (response.headers.get("content-type") ?? "").toLowerCase();
      if (type.includes("text/html")) throw new Error("返回 HTML（可能被网关拦截）");
      const text = await response.text();
      if (text.length === 0) throw new Error("响应为空");
      if (text.length > MAX_BYTES) throw new Error("响应超过 16 MB");
      return text;
    } catch (error) {
      lastError = error;
      if (attempt < FETCH_ATTEMPTS) {
        await new Promise((done) => setTimeout(done, 1500 * attempt));
      }
    } finally {
      clearTimeout(timer);
    }
  }
  const reason = lastError instanceof Error ? lastError.message : String(lastError);
  throw new Error(`${url} 拉取失败：${reason}`);
}

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function formatBytes(bytes) {
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

async function main() {
  const target = resolve(process.cwd(), process.argv[2] ?? "dist/adlist.txt");
  const sources = resolveSources();

  const blocked = new Set();
  const upstreamAllowed = new Set();
  const localAllowed = new Set();
  let parsedLines = 0;

  console.log(`[adlist] 聚合 ${sources.length} 个源`);
  for (const source of sources) {
    const text = await fetchSource(source);
    let sourceLines = 0;
    for (const rawLine of text.split("\n")) {
      const parsed = parseListLine(rawLine);
      if (parsed === null) continue;
      sourceLines += 1;
      for (const domain of parsed.domains) {
        if (parsed.allow) upstreamAllowed.add(domain);
        else blocked.add(domain);
      }
    }
    parsedLines += sourceLines;
    console.log(`[adlist]   ${source} → ${sourceLines} 行，累计 ${blocked.size} 条黑名单`);
  }

  // 先应用外部源 @@ 例外，避免外部源静默覆盖本地 config/adblock-extra.txt
  let removedByUpstreamAllow = 0;
  for (const domain of upstreamAllowed) {
    if (blocked.delete(domain)) removedByUpstreamAllow += 1;
  }

  const extraText = await readOptionalText(resolve(repoRoot, "config/adblock-extra.txt"));
  if (extraText !== null) {
    let added = 0;
    for (const rawLine of extraText.split("\n")) {
      const parsed = parseListLine(rawLine);
      if (parsed === null) continue;
      for (const domain of parsed.domains) {
        if (parsed.allow) localAllowed.add(domain);
        else if (!blocked.has(domain)) {
          blocked.add(domain);
          added += 1;
        }
      }
    }
    console.log(`[adlist]   config/adblock-extra.txt → 追加 ${added} 条`);
  }

  const allowText = await readOptionalText(resolve(repoRoot, "config/adblock-allowlist.txt"));
  if (allowText !== null) {
    let added = 0;
    for (const rawLine of allowText.split("\n")) {
      const parsed = parseListLine(rawLine);
      if (parsed === null) continue;
      for (const domain of parsed.domains) {
        if (!localAllowed.has(domain)) {
          localAllowed.add(domain);
          added += 1;
        }
      }
    }
    console.log(`[adlist]   config/adblock-allowlist.txt → 白名单 ${added} 条`);
  }

  let removedByAllow = removedByUpstreamAllow;
  for (const domain of localAllowed) {
    if (blocked.delete(domain)) removedByAllow += 1;
  }

  const beforePrune = blocked.size;
  const domains = pruneRedundantSubdomains([...blocked]);
  const pruned = beforePrune - domains.length;
  const ratio = beforePrune === 0 ? 0 : (pruned / beforePrune) * 100;

  const output = domains.join("\n");
  const buffer = Buffer.from(output, "utf8");
  if (buffer.byteLength > MAX_BYTES) {
    throw new Error(
      `产物 ${formatBytes(buffer.byteLength)} 超过 16 MB 上限，需再精简源或加严白名单`
    );
  }
  const defaultMinDomains = process.env.ADLIST_SOURCES ? 1000 : 50000;
  const minDomains = Number(process.env.ADLIST_MIN_DOMAINS ?? defaultMinDomains);
  if (domains.length === 0) throw new Error("聚合结果为空，拒绝写入");
  if (Number.isFinite(minDomains) && domains.length < minDomains) {
    throw new Error(`聚合条目骤降至 ${domains.length}（低于安全阈值 ${minDomains}），拒绝覆盖线上规则`);
  }

  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, buffer);

  console.log(
    `[adlist] 解析 ${parsedLines} 行 → 唯一域名 ${beforePrune}，白名单剔除 ${removedByAllow}`
  );
  console.log(
    `[adlist] 父子域剪枝移除 ${pruned} 条（${ratio.toFixed(1)}%），保留 ${domains.length} 条`
  );
  console.log(
    `[adlist] 体积 ${buffer.byteLength} 字节（${formatBytes(buffer.byteLength)}），sha256=${sha256(buffer)}`
  );
  console.log(`[adlist] 已写入 ${target}`);
}

main().catch((error) => {
  console.error(`[adlist] 构建失败：${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});

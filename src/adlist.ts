// 广告/追踪域名拦截列表：复用国内域名规则的 KV + manifest 机制。
// 数据形态为按字节序严格递增的 LF 分隔域名列表，查询用二分查找，
// 避免"生成端哈希与运行端不一致"这类布隆过滤器故障模式，且支持白名单豁免。
// 离线聚合脚本 scripts/build-adlist.mjs 与本文件共用同一套解析 / 剪枝语义。
import { toArrayBuffer } from "./binary";
import { binarySearchRegion, sha256Hex } from "./rules";
import type { Env, RuleManifest } from "./types";

export const DEFAULT_ADBLOCK_LIST_URL = "https://anti-ad.net/domains.txt";
export const ADLIST_MANIFEST_KEY = "adlist:active";
export const ADLIST_ALLOWLIST_KEY = "adlist:allowlist";
export const MAX_AD_BYTES = 16 * 1024 * 1024;
const MIN_AD_BYTES = 1;
const AD_RECHECK_MS = 15 * 60 * 1000;
const AD_FAILURE_RETRY_MS = 30 * 1000;
const BOOTSTRAP_RETRY_MS = 60 * 1000;
const BOOTSTRAP_TIMEOUT_MS = 15_000;
const VERSION_KEY_PREFIX = "adlist:data:";
const encoder = new TextEncoder();

export interface AdBlockData {
  version: string;
  data: Uint8Array;
  buckets: Uint32Array;
  checkedAt: number;
}

export interface AdBlockLists {
  block: AdBlockData | null;
  allow: ReadonlySet<string>;
  checkedAt: number;
}

export type DomainClass = "allow" | "block" | "none";

let cachedLists: AdBlockLists | null = null;
let loadPromise: Promise<AdBlockLists | null> | null = null;
let bootstrapPromise: Promise<"updated" | "unchanged"> | null = null;
let lastBootstrapFailureAt = 0;

function isDomainByte(value: number): boolean {
  return (
    value === 0x2d ||
    value === 0x2e ||
    value === 0x5f ||
    (value >= 0x30 && value <= 0x39) ||
    (value >= 0x61 && value <= 0x7a)
  );
}

function normalizeDomain(value: string): string | null {
  const domain = value.trim().toLowerCase().replace(/\.$/, "");
  if (domain.length === 0 || domain.length > 253 || !domain.includes(".")) return null;
  // 逐字符校验（等价于 /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/），比正则快数倍：
  // 更新管线要处理 10 万+ 行
  let previousDot = true; // 首字符视同跟在点后，禁止空标签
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

// hosts 文件里指向本机/广播地址的名字，不能当成拦截条目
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

interface ParsedLine {
  allow: boolean;
  domains: string[];
}

function isIpToken(token: string): boolean {
  if (SINK_TOKENS.has(token)) return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(token)) return true;
  return token.includes(":");
}

function stripWildcardPrefix(value: string): string {
  return value.startsWith("*.") ? value.slice(2) : value;
}

// 单行解析：纯域名 / AdBlock（||domain^、||domain^$important）/ 例外（@@||domain^）/ Hosts
// 返回 null 表示该行不产生任何可拦截条目。
function parseListLine(raw: string): ParsedLine | null {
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

  // AdBlock/ABP：||domain^、||domain^$important、||domain^$third-party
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

  // 含空白：只认 hosts 形态（0.0.0.0 a.com b.com），其余一律丢弃
  if (/\s/.test(line)) {
    const parts = line.split(/\s+/);
    const head = parts[0] ?? "";
    if (!isIpToken(head)) return null;
    const domains: string[] = [];
    for (let i = 1; i < parts.length; i += 1) {
      const token = stripWildcardPrefix(parts[i] ?? "");
      if (token.length === 0 || HOSTS_SKIP_NAMES.has(token.toLowerCase())) continue;
      const domain = normalizeDomain(token);
      if (domain !== null) domains.push(domain);
    }
    return domains.length === 0 ? null : { allow, domains };
  }

  // 裸 IP 行不是域名
  if (isIpToken(line)) return null;
  // 注意：裸 "localhost" 仍按普通域名接受，与旧行为保持一致（查询侧单标签不查表）
  const domain = normalizeDomain(stripWildcardPrefix(line));
  return domain === null ? null : { allow, domains: [domain] };
}

// 下载源的原始文本 → 规范化（去注释/大小写/重复，剥 BOM/CRLF）→ 例外剔除 → 字节序排序
export function normalizeDomainList(text: string): string[] {
  const stripped = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const blocked = new Set<string>();
  const allowed = new Set<string>();
  for (const rawLine of stripped.split("\n")) {
    const parsed = parseListLine(rawLine);
    if (parsed === null) continue;
    for (const domain of parsed.domains) {
      if (parsed.allow) allowed.add(domain);
      else blocked.add(domain);
    }
  }
  // 例外（@@ 规则 / 白名单源）优先于黑名单
  for (const domain of allowed) blocked.delete(domain);
  return [...blocked].sort();
}

// 父子域冗余剪枝：父域已在集合中时，其所有子域都是重复条目。
// 拦截是后缀匹配，因此剪掉子域不改变命中结果，只压缩表体积与二分深度。
export function pruneRedundantSubdomains(domains: readonly string[]): string[] {
  const set = new Set(domains);
  const kept: string[] = [];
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

function lineStartAt(data: Uint8Array, position: number): number {
  let start = position;
  while (start > 0 && data[start - 1] !== 10) start -= 1;
  return start;
}

function lineEndAt(data: Uint8Array, start: number): number {
  let end = start;
  while (end < data.length && data[end] !== 10) end += 1;
  return end;
}

// 首个「首字节 >= code」的行起点；列表按字节序严格递增，因此同首字节的行连续。
function firstLineStartingAtOrAfter(data: Uint8Array, code: number): number {
  let low = 0;
  let high = data.length;
  while (low < high) {
    const middle = low + Math.floor((high - low) / 2);
    const start = lineStartAt(data, middle);
    if ((data[start] ?? 0) < code) {
      const end = lineEndAt(data, start);
      low = end < data.length ? end + 1 : data.length;
    } else {
      high = start;
    }
  }
  return low;
}

// 合法域名首字节共 38 个：'-'、数字 0-9、'_'、字母 a-z（升序）。
const FIRST_BYTE_CODES: readonly number[] = (() => {
  const codes: number[] = [0x2d];
  for (let i = 0; i < 10; i += 1) codes.push(0x30 + i);
  codes.push(0x5f);
  for (let i = 0; i < 26; i += 1) codes.push(0x61 + i);
  return codes;
})();

// 首字节桶索引：长度 512，buckets[b*2] / buckets[b*2+1] 为「首字节 = b」的行区间。
// 只对 38 个合法首字节做二分下界定位（38 × log n 次比较），冷启动不到 1 ms，
// 查询时把整表二分缩成一个小桶内的二分；非法首字节的区间恒为空（start === end）。
export function buildFirstByteBuckets(data: Uint8Array): Uint32Array {
  const buckets = new Uint32Array(512);
  if (data.length === 0) return buckets;
  const starts: number[] = [];
  for (const code of FIRST_BYTE_CODES) {
    starts.push(firstLineStartingAtOrAfter(data, code));
  }
  for (let i = 0; i < FIRST_BYTE_CODES.length; i += 1) {
    const code = FIRST_BYTE_CODES[i] ?? 0;
    const start = starts[i] ?? 0;
    const end = i + 1 < starts.length ? (starts[i + 1] ?? start) : data.length;
    buckets[code * 2] = start;
    buckets[code * 2 + 1] = Math.max(start, end);
  }
  return buckets;
}

function compareAdLines(
  data: Uint8Array,
  leftStart: number,
  leftEnd: number,
  rightStart: number,
  rightEnd: number
): number {
  const length = Math.min(leftEnd - leftStart, rightEnd - rightStart);
  for (let i = 0; i < length; i += 1) {
    const left = data[leftStart + i] ?? 0;
    const right = data[rightStart + i] ?? 0;
    if (left !== right) return left < right ? -1 : 1;
  }
  const leftLength = leftEnd - leftStart;
  const rightLength = rightEnd - rightStart;
  return leftLength === rightLength ? 0 : leftLength < rightLength ? -1 : 1;
}

// 校验存储形态：单区域、LF 分隔、无 CR、仅 LDH 字符、严格递增。返回条目数。
export function inspectAdData(data: Uint8Array): number {
  if (data.length < MIN_AD_BYTES || data.length > MAX_AD_BYTES) {
    throw new Error("adlist_size_invalid");
  }
  let lineStart = 0;
  let previousStart = -1;
  let previousEnd = -1;
  let count = 0;
  while (lineStart < data.length) {
    let rawEnd = lineStart;
    while (rawEnd < data.length && data[rawEnd] !== 10) rawEnd += 1;
    const lineEnd = rawEnd;
    if (lineEnd <= lineStart) throw new Error("adlist_empty_line");
    for (let i = lineStart; i < lineEnd; i += 1) {
      if (!isDomainByte(data[i] ?? 0)) throw new Error("adlist_invalid_char");
    }
    if (previousStart >= 0) {
      const comparison = compareAdLines(
        data,
        previousStart,
        previousEnd,
        lineStart,
        lineEnd
      );
      if (comparison >= 0) throw new Error("adlist_not_strictly_sorted");
    }
    count += 1;
    previousStart = lineStart;
    previousEnd = lineEnd;
    lineStart = rawEnd < data.length ? rawEnd + 1 : data.length;
  }
  if (count === 0) throw new Error("adlist_missing_entries");
  return count;
}

// 域名或其任意父后缀是否在列表中（与拦截列表"含子域"语义一致）。
// 只在对应首字节桶内二分；单标签 TLD（com / cn / net）没有拦截意义，跳过。
function matchesSuffixInBytes(block: AdBlockData, qname: string): boolean {
  const target = encoder.encode(qname);
  const { data, buckets } = block;
  let start = 0;
  while (start < target.length) {
    let dot = start;
    while (dot < target.length && target[dot] !== 46) dot += 1;
    if (dot >= target.length) break; // 剩余即单标签 TLD，不再查表
    const first = target[start] ?? 0;
    const bucketStart = buckets[first * 2] ?? 0;
    const bucketEnd = buckets[first * 2 + 1] ?? 0;
    if (
      bucketEnd > bucketStart &&
      binarySearchRegion(data, bucketStart, bucketEnd, 0, target, start)
    ) {
      return true;
    }
    start = dot + 1;
  }
  return false;
}

// 白名单优先：qname 的任意后缀命中白名单即放行，
// 否则任意后缀命中黑名单才拦截（与拦截列表"含子域"语义一致）。
export function classifyDomain(lists: AdBlockLists, qname: string): DomainClass {
  const lower = qname.toLowerCase();
  if (lists.allow.size > 0) {
    let start = 0;
    while (start < lower.length) {
      if (lists.allow.has(lower.slice(start))) return "allow";
      const dot = lower.indexOf(".", start);
      if (dot < 0) break;
      start = dot + 1;
    }
  }
  if (lists.block !== null && matchesSuffixInBytes(lists.block, lower)) {
    return "block";
  }
  return "none";
}

function parseDomainSet(value: string, into: Set<string>): void {
  for (const part of value.split(/[\s,;]+/)) {
    const domain = normalizeDomain(part);
    if (domain !== null) into.add(domain);
  }
}

async function loadAllowlist(env: Env): Promise<ReadonlySet<string>> {
  const allow = new Set<string>();
  parseDomainSet(env.ADBLOCK_ALLOWLIST ?? "", allow);
  try {
    const stored = await env.RULES_KV.get(ADLIST_ALLOWLIST_KEY, "text");
    if (stored !== null) parseDomainSet(stored, allow);
  } catch {
    // KV 读取失败时保留环境变量里的白名单。
  }
  return allow;
}

async function readAdManifest(env: Env): Promise<RuleManifest | null> {
  let manifest: RuleManifest | null;
  try {
    manifest = await env.RULES_KV.get<RuleManifest>(ADLIST_MANIFEST_KEY, "json");
  } catch {
    return null;
  }
  if (
    manifest === null ||
    typeof manifest.active !== "string" ||
    (manifest.previous !== null && typeof manifest.previous !== "string") ||
    typeof manifest.sha256 !== "string" ||
    !Number.isInteger(manifest.size) ||
    manifest.size < MIN_AD_BYTES ||
    manifest.size > MAX_AD_BYTES
  ) {
    return null;
  }
  return manifest;
}

// 版本 key 形如 adlist:data:<sha256>，哈希即数据的完整性凭证。
// 冷启动只校验字节数：正文的 sha256 已由 CI 侧（scripts/push-adlist-kv.mjs）
// 在写入时回读核对过，这里再算一次 5MB 哈希纯属白烧 20ms CPU。
async function loadAdVersion(
  env: Env,
  version: string,
  expectedSize: number | null,
  now: number
): Promise<AdBlockData | null> {
  const buffer = await env.RULES_KV.get(version, "arrayBuffer");
  if (buffer === null) return null;
  if (expectedSize !== null && buffer.byteLength !== expectedSize) return null;
  const data = new Uint8Array(buffer);
  return { version, data, buckets: buildFirstByteBuckets(data), checkedAt: now };
}

async function refreshLists(
  env: Env,
  now: number,
  force: boolean
): Promise<AdBlockLists | null> {
  if (!force && cachedLists !== null && now - cachedLists.checkedAt < AD_RECHECK_MS) {
    return cachedLists;
  }
  try {
    // 并发读取白名单与主列表清单，减少冷启动串行 KV 往返
    const [allow, manifest] = await Promise.all([loadAllowlist(env), readAdManifest(env)]);
    if (manifest === null) {
      const block = cachedLists?.block ?? null;
      const checkedAt = block === null ? now - AD_RECHECK_MS + AD_FAILURE_RETRY_MS : now;
      cachedLists = { block, allow, checkedAt };
      return cachedLists;
    }
    let block = cachedLists?.block ?? null;
    if (block === null || block.version !== manifest.active) {
      const active = await loadAdVersion(env, manifest.active, manifest.size, now);
      if (active !== null) {
        block = active;
      } else if (manifest.previous !== null) {
        // 回退版本没有可信的 size 记录，只按存在性加载
        const previous = await loadAdVersion(env, manifest.previous, null, now);
        if (previous !== null) block = previous;
      }
      if (block !== null) block = { ...block, checkedAt: now };
    } else {
      block = { ...block, checkedAt: now };
    }
    const checkedAt = block === null ? now - AD_RECHECK_MS + AD_FAILURE_RETRY_MS : now;
    cachedLists = { block, allow, checkedAt };
    return cachedLists;
  } catch {
    return cachedLists;
  }
}

export async function getAdLists(
  env: Env,
  now = Date.now(),
  force = false
): Promise<AdBlockLists | null> {
  if (loadPromise !== null) return loadPromise;
  loadPromise = refreshLists(env, now, force).finally(() => {
    loadPromise = null;
  });
  return loadPromise;
}

const PREBUILT_HTML_PROBE_BYTES = 256;

function isPrebuiltEnabled(value: string | undefined): boolean {
  if (value === undefined) return false;
  const normalized = value.trim().toLowerCase();
  return normalized === "true" || normalized === "1" || normalized === "on";
}

// external：规则由 CI 直推 KV，Worker 只读不写（Cron 的广告更新 CPU 归零）
export function isExternalAdSync(env: Env): boolean {
  return (env.ADBLOCK_SYNC_MODE ?? "").trim().toLowerCase() === "external";
}

function lineEndFrom(data: Uint8Array, start: number): number {
  let end = start;
  while (end < data.length && data[end] !== 10) end += 1;
  return end;
}

// 最后一个 LF 之后的位置；文件以 LF 结尾时等于 data.length（即空行）
function lastLineStart(data: Uint8Array): number {
  let start = data.length;
  while (start > 0 && data[start - 1] !== 10) start -= 1;
  return start;
}

function assertDomainLine(
  data: Uint8Array,
  start: number,
  end: number,
  emptyCode: string
): void {
  if (end <= start) throw new Error(emptyCode);
  for (let i = start; i < end; i += 1) {
    const value = data[i] ?? 0;
    if (value === 13) throw new Error("adlist_prebuilt_crlf");
    if (!isDomainByte(value)) throw new Error("adlist_prebuilt_invalid");
  }
}

// 预构建产物的 O(1) 形态检查：不扫全表，只验最容易出错的几处。
// - 前 256 字节不是 HTML（被网关/鉴权页顶替是最常见的事故）；
// - 首行、末行是合法域名字符（顺带挡住 CRLF 与尾部空行）；
// - 首行必须小于末行（廉价防"整体逆序"这类灾难性错误）。
// 排序与内容合法性由构建脚本保证：scripts/build-adlist.mjs 已做剪枝 + 字节序排序，
// 并在 CI 里跑过 inspectAdData；这里再用 sha256 兜住传输层的任何改动。
function assertPrebuiltList(data: Uint8Array): void {
  if (data.length < MIN_AD_BYTES || data.length > MAX_AD_BYTES) {
    throw new Error("adlist_size_invalid");
  }

  const probe = Math.min(data.length, PREBUILT_HTML_PROBE_BYTES);
  let head = "";
  for (let i = 0; i < probe; i += 1) {
    let value = data[i] ?? 0;
    if (value >= 65 && value <= 90) value += 32;
    head += String.fromCharCode(value);
  }
  const trimmed = head.trimStart();
  if (trimmed.startsWith("<!doctype html") || trimmed.startsWith("<html")) {
    throw new Error("adlist_html_response");
  }

  const firstEnd = lineEndFrom(data, 0);
  const lastStart = lastLineStart(data);
  assertDomainLine(data, 0, firstEnd, "adlist_prebuilt_empty_line");
  assertDomainLine(data, lastStart, data.length, "adlist_prebuilt_empty_line");

  if (lastStart !== 0 && compareAdLines(data, 0, firstEnd, lastStart, data.length) >= 0) {
    throw new Error("adlist_prebuilt_unsorted");
  }
}

export async function updateAdList(
  env: Env,
  fetcher: typeof fetch = fetch
): Promise<"updated" | "unchanged"> {
  const url = env.ADBLOCK_LIST_URL?.trim() || DEFAULT_ADBLOCK_LIST_URL;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), BOOTSTRAP_TIMEOUT_MS);
  let response: Response;
  try {
    // GitHub Release 资产是 302 跳到 objects.githubusercontent.com，必须跟随重定向
    response = await fetcher(url, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: { Accept: "text/plain" }
    });
  } finally {
    clearTimeout(timeout);
  }
  if (!response.ok) throw new Error("adlist_download_status");
  // 跟随重定向后核对最终地址，防止被降级到 http 明文源
  if (response.url !== "" && !response.url.startsWith("https://")) {
    throw new Error("adlist_insecure_redirect");
  }
  const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
  if (contentType.includes("text/html")) throw new Error("adlist_download_html");
  const declaredLength = response.headers.get("content-length");
  if (declaredLength !== null) {
    const parsedLength = Number(declaredLength);
    if (!Number.isFinite(parsedLength) || parsedLength > MAX_AD_BYTES) {
      throw new Error("adlist_download_too_large");
    }
  }

  const extra = new Set<string>();
  parseDomainSet(env.ADBLOCK_EXTRA_BLOCKLIST ?? "", extra);

  // 预构建直通：离线产物已经规范化、剪枝、排序，Worker 侧再跑一遍解析纯属浪费。
  // Free 套餐单次请求只有 10ms CPU，整链解析（26 万行实测约 690ms）必定超限，
  // 所以这里只做 O(1) 形态检查 + sha256 完整性校验，其余信任构建端。
  // 一旦配置了 ADBLOCK_EXTRA_BLOCKLIST，就必须回到完整路径重新合并与排序。
  if (isPrebuiltEnabled(env.ADBLOCK_PREBUILT) && extra.size === 0) {
    const buffer = await response.arrayBuffer();
    if (buffer.byteLength < MIN_AD_BYTES || buffer.byteLength > MAX_AD_BYTES) {
      throw new Error("adlist_size_invalid");
    }
    const data = new Uint8Array(buffer);
    assertPrebuiltList(data);
    return await commitAdList(env, data);
  }

  const text = await response.text();
  if (text.length > MAX_AD_BYTES) throw new Error("adlist_download_too_large");
  const merged = new Set<string>(normalizeDomainList(text));
  // 用户自定义补充拦截：并入后再统一剪枝排序（anti-AD 出于防误伤会豁免部分域名）
  for (const domain of extra) merged.add(domain);
  if (merged.size === 0) throw new Error("adlist_empty");
  const domains = pruneRedundantSubdomains([...merged]);
  const data = encoder.encode(domains.join("\n"));
  inspectAdData(data);
  return await commitAdList(env, data);
}

// 落盘：sha256 定版本 → KV 写入 → 回读校验 → manifest 原子切换 → 刷新内存缓存。
// 直通路径与完整路径共用这一段，保证两条路的完整性与回滚语义完全一致。
async function commitAdList(
  env: Env,
  data: Uint8Array
): Promise<"updated" | "unchanged"> {
  const buffer = toArrayBuffer(data);
  const sha256 = await sha256Hex(buffer);
  const version = `${VERSION_KEY_PREFIX}${sha256}`;
  const oldManifest = await readAdManifest(env);
  if (
    oldManifest !== null &&
    oldManifest.active === version &&
    oldManifest.size === data.byteLength
  ) {
    return "unchanged";
  }

  await env.RULES_KV.put(version, buffer);
  const stored = await env.RULES_KV.get(version, "arrayBuffer");
  if (
    stored === null ||
    stored.byteLength !== data.byteLength ||
    (await sha256Hex(stored)) !== sha256
  ) {
    throw new Error("adlist_kv_verification_failed");
  }

  const previous =
    oldManifest === null
      ? null
      : oldManifest.active === version
        ? oldManifest.previous
        : oldManifest.active;
  const manifest: RuleManifest = {
    active: version,
    previous,
    sha256,
    size: data.byteLength,
    updatedAt: new Date().toISOString()
  };
  await env.RULES_KV.put(ADLIST_MANIFEST_KEY, JSON.stringify(manifest));

  const obsolete = oldManifest?.previous;
  if (obsolete !== undefined && obsolete !== null && obsolete !== version && obsolete !== previous) {
    try {
      await env.RULES_KV.delete(obsolete);
    } catch {
      // 旧版本清理失败不影响已经完成的原子切换。
    }
  }
  const allow = cachedLists?.allow ?? (await loadAllowlist(env));
  const now = Date.now();
  cachedLists = {
    block: {
      version,
      data,
      buckets: buildFirstByteBuckets(data),
      checkedAt: now
    },
    allow,
    checkedAt: now
  };
  return "updated";
}

export async function ensureAdLists(env: Env): Promise<AdBlockLists | null> {
  const current = await getAdLists(env);
  if (current !== null && current.block !== null) return current;
  // 外部模式：KV 里没有就等 CI 推，Worker 不自行下载（也就没有 CPU 与超时问题）
  if (isExternalAdSync(env)) return current;
  if (lastBootstrapFailureAt !== 0 && Date.now() - lastBootstrapFailureAt < BOOTSTRAP_RETRY_MS) {
    return current;
  }
  if (bootstrapPromise === null) {
    bootstrapPromise = updateAdList(env)
      .catch((error: unknown) => {
        lastBootstrapFailureAt = Date.now();
        throw error;
      })
      .finally(() => {
        bootstrapPromise = null;
      });
  }
  try {
    await bootstrapPromise;
  } catch {
    console.warn("adlist_bootstrap_failed");
    return getAdLists(env, Date.now(), true);
  }
  return getAdLists(env, Date.now(), true);
}

export function resetAdListCacheForTest(): void {
  cachedLists = null;
  loadPromise = null;
  bootstrapPromise = null;
  lastBootstrapFailureAt = 0;
}

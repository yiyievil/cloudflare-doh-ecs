import { toArrayBuffer } from "./binary";
import {
  buildDnsError,
  buildNxdomainWithSoa,
  buildSinkholeResponse,
  cnameChainTargets,
  DnsFormatError,
  dnssecDo,
  minAnswerTtl,
  parseDnsMessage,
  validateUpstreamResponse,
  type DnsMessageInfo,
  type DnsQuestion
} from "./dns";
import { rewriteEcs } from "./ecs";
import { clientIpFromSingleHeader, clientIpFromXff, subnetForEcs, type EcsSubnet } from "./ip";
import { ensureRules, isDomesticDomain, updateRules } from "./rules";
import { classifyDomain, ensureAdLists, getAdLists, isExternalAdSync, updateAdList, type AdBlockLists } from "./adlist";
import {
  cleanupStats,
  flushStats,
  handleStatsRequest,
  maybeFlushStats,
  recordBlocked,
  recordCacheHit,
  recordQuery,
  recordUpstreamLatency,
  resetStatsForTest
} from "./stats";
import { readConfig, type WorkerConfig } from "./config";
import { resetAdListCacheForTest } from "./adlist";
import type { Env, WaitUntil } from "./types";

const MAX_REQUEST_BYTES = 4096;
const MAX_RESPONSE_BYTES = 65535;
const UPSTREAM_TIMEOUT_MS = 2000;
// ECS 掩码：IPv4 /24、IPv6 /48，兼顾 CDN 就近调度与客户端地址隐私。
const ECS_IPV4_PREFIX = 24;
const ECS_IPV6_PREFIX = 48;
const DNS_CONTENT_TYPE = "application/dns-message";
const CACHE_MIN_TTL = 30;
const CACHE_MAX_TTL = 1800;
const CACHE_DEFAULT_TTL = 60;
// 拦截结果的缓存时长：广告 SDK 会高频重试同一域名，让客户端自己记住拦截结论
const BLOCKED_CACHE_TTL = 300;
// 过期后仍可立即应答的窗口；应答同时后台刷新（stale-while-revalidate）
const STALE_WINDOW_MS = 30 * 60 * 1000;
const STALE_WINDOW_SECONDS = Math.floor(STALE_WINDOW_MS / 1000);
// PoP 级 L2 边缘缓存（caches.default）内部键前缀；仅在 handler 内惰性访问，严禁全局作用域调用
const EDGE_CACHE_ORIGIN = "https://doh-edge-cache.internal/v1/";
// 主路上游超过该时长未应答即启动备路对冲，先到先用
const HEDGE_DELAY_MS = 150;

// 内存级 DNS 响应缓存，减少重复上游查询；同时限制条目数与总字节数，防 Isolate 128 MB OOM
const DNS_CACHE_MAX_SIZE = 4096;
const MAX_CACHEABLE_RESPONSE_BYTES = 4096;
const DNS_CACHE_MAX_BYTES = 8 * 1024 * 1024;
// 拒绝公网反射/区域传送类非常规查询（IXFR=251, AXFR=252, ANY=255）
const BLOCKED_QTYPES = new Set([251, 252, 255]);

interface DnsCacheEntry {
  body: Uint8Array;
  expiresAt: number;
  staleUntil: number;
  maxAge: number;
  // 写入时生效的拦截表版本；规则库更新后旧条目立即作废，避免继续放行已拉黑的域名
  adVersion: string | null;
}
const dnsCache = new Map<string, DnsCacheEntry>();
let dnsCacheBytes = 0;
const refreshInflight = new Set<string>();
interface DnsFetchOutcome {
  body: Uint8Array;
  maxAge: number;
}

// 同一 cacheKey 的并发回源只打一次上游；App 启动瞬间的重复查询直接复用结果。
const inflightQueries = new Map<string, Promise<DnsFetchOutcome | null>>();

function isForcedDomestic(ruleName: string, suffixes: readonly string[]): boolean {
  if (suffixes.length === 0) return false;
  const lower = ruleName.toLowerCase();
  return suffixes.some((suffix) => lower === suffix || lower.endsWith("." + suffix));
}

// 缓存键必须覆盖完整 question 与 ECS 子网：截断键会让长域名互相污染，
// 且不同子网客户端会共享彼此的 CDN 解析结果。
function dnsCacheKey(parsed: DnsMessageInfo, doBit: boolean, subnetKey: string): string {
  const ruleName = parsed.question.name.ruleName;
  if (ruleName === null || ruleName.length === 0) return "";
  return `${ruleName}|${parsed.question.type}|${parsed.question.class}|${doBit ? 1 : 0}|${subnetKey}`;
}

function subnetKeyOf(subnet: EcsSubnet | null): string {
  if (subnet === null) return "-";
  const usedBytes = Math.ceil(subnet.prefixLength / 8);
  let hex = "";
  for (let i = 0; i < usedBytes; i += 1) {
    hex += (subnet.network[i] ?? 0).toString(16).padStart(2, "0");
  }
  return `${subnet.family}/${subnet.prefixLength}/${hex}`;
}

// 从缓存生成响应：必须把响应报文的 2 字节事务 ID 替换为当前请求的事务 ID，
// 否则客户端会因 ID 不匹配而丢弃响应。
function withTransactionId(body: Uint8Array, query: Uint8Array): Uint8Array {
  const copy = body.slice();
  if (copy.length >= 2 && query.length >= 2) {
    copy[0] = query[0] ?? 0;
    copy[1] = query[1] ?? 0;
  }
  return copy;
}

function dnsCacheDelete(key: string): void {
  const existing = dnsCache.get(key);
  if (existing === undefined) return;
  dnsCacheBytes -= existing.body.byteLength;
  dnsCache.delete(key);
}

function dnsCacheInsert(key: string, entry: DnsCacheEntry): void {
  if (key === "" || entry.body.byteLength > MAX_CACHEABLE_RESPONSE_BYTES) return;
  dnsCacheDelete(key);
  while (
    dnsCache.size >= DNS_CACHE_MAX_SIZE ||
    dnsCacheBytes + entry.body.byteLength > DNS_CACHE_MAX_BYTES
  ) {
    const firstKey = dnsCache.keys().next().value;
    if (firstKey === undefined) break;
    dnsCacheDelete(firstKey);
  }
  const copy = entry.body.slice();
  dnsCache.set(key, {
    body: copy,
    expiresAt: entry.expiresAt,
    staleUntil: entry.staleUntil,
    maxAge: entry.maxAge,
    adVersion: entry.adVersion
  });
  dnsCacheBytes += copy.byteLength;
}

function dnsCacheSet(
  key: string,
  body: Uint8Array,
  ttlSeconds: number,
  adVersion: string | null
): void {
  if (key === "" || body.byteLength > MAX_CACHEABLE_RESPONSE_BYTES) return;
  const expiresAt = Date.now() + ttlSeconds * 1000;
  dnsCacheInsert(key, {
    body,
    expiresAt,
    staleUntil: expiresAt + STALE_WINDOW_MS,
    maxAge: ttlSeconds,
    adVersion
  });
}

function getEdgeCache(): Cache | null {
  try {
    const storage = (globalThis as { caches?: { default?: Cache } }).caches;
    return storage?.default ?? null;
  } catch {
    return null;
  }
}

function edgeCacheRequest(cacheKey: string, adVersion: string | null): Request {
  const versionPart = encodeURIComponent(adVersion ?? "none");
  const keyPart = encodeURIComponent(cacheKey);
  return new Request(`${EDGE_CACHE_ORIGIN}${versionPart}/${keyPart}`, { method: "GET" });
}

async function edgeCacheGet(
  cacheKey: string,
  adVersion: string | null
): Promise<DnsCacheEntry | null> {
  if (cacheKey === "") return null;
  const cache = getEdgeCache();
  if (cache === null) return null;
  try {
    const matched = await cache.match(edgeCacheRequest(cacheKey, adVersion));
    if (matched === undefined) return null;
    const expiresAt = Number(matched.headers.get("x-doh-expires-at"));
    const staleUntil = Number(matched.headers.get("x-doh-stale-until"));
    const maxAge = Number(matched.headers.get("x-doh-max-age"));
    if (!Number.isFinite(expiresAt) || !Number.isFinite(staleUntil) || !Number.isFinite(maxAge)) {
      return null;
    }
    const buffer = await matched.arrayBuffer();
    if (buffer.byteLength < 12 || buffer.byteLength > MAX_CACHEABLE_RESPONSE_BYTES) {
      return null;
    }
    return {
      body: new Uint8Array(buffer),
      expiresAt,
      staleUntil,
      maxAge,
      adVersion
    };
  } catch {
    return null;
  }
}

function edgeCachePut(
  cacheKey: string,
  body: Uint8Array,
  ttlSeconds: number,
  adVersion: string | null,
  ctx?: WaitUntil
): void {
  if (cacheKey === "" || body.byteLength > MAX_CACHEABLE_RESPONSE_BYTES) return;
  const cache = getEdgeCache();
  if (cache === null) return;
  const expiresAt = Date.now() + ttlSeconds * 1000;
  const staleUntil = expiresAt + STALE_WINDOW_MS;
  const edgeMaxAge = ttlSeconds + STALE_WINDOW_SECONDS;
  // 内部 caches.default 键已包含 adVersion + question + DO + ECS 子网，彼此严格隔离；
  // 返回给客户端的外层 HTTP 响应仍由 dnsResponse() 强制设置 Cache-Control: private。
  const response = new Response(toArrayBuffer(body.slice()), {
    status: 200,
    headers: {
      "Content-Type": DNS_CONTENT_TYPE,
      "Cache-Control": `public, max-age=${edgeMaxAge}`,
      "X-Doh-Expires-At": String(expiresAt),
      "X-Doh-Stale-Until": String(staleUntil),
      "X-Doh-Max-Age": String(ttlSeconds)
    }
  });
  const task = Promise.resolve()
    .then(() => cache.put(edgeCacheRequest(cacheKey, adVersion), response))
    .catch(() => undefined);
  if (ctx !== undefined) {
    ctx.waitUntil(task);
  }
}

function resetDnsCacheForTest(): void {
  dnsCache.clear();
  dnsCacheBytes = 0;
  refreshInflight.clear();
  inflightQueries.clear();
}

class UpstreamFailure extends Error {
  constructor(
    readonly reason: string,
    readonly detail?: string
  ) {
    super(reason);
    this.name = "UpstreamFailure";
  }
}

interface UpstreamFailureDiagnostic {
  reason: string;
  detail?: string;
}

function safeFetchErrorDetail(error: unknown): string {
  if (!(error instanceof Error)) return `non_error:${typeof error}`;
  return `${error.name}: ${error.message}`
    .replace(/https:\/\/[^\s"'<>]+/gi, "[url]")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 240);
}

function upstreamFailureDiagnostic(error: unknown): UpstreamFailureDiagnostic {
  if (error instanceof UpstreamFailure) {
    return error.detail === undefined
      ? { reason: error.reason }
      : { reason: error.reason, detail: error.detail };
  }
  if (error instanceof DnsFormatError) return { reason: `dns_${error.message}` };
  return { reason: "unexpected_error" };
}

function logUpstreamFailure(
  group: "domestic" | "global",
  role: "primary" | "fallback",
  diagnostic: UpstreamFailureDiagnostic
): void {
  // 不记录查询域名、DNS 报文、客户端地址或自定义上游 URL。
  console.warn("doh_upstream_failed", { group, role, ...diagnostic });
}

function emptyResponse(status: number, extraHeaders?: HeadersInit): Response {
  const headers = new Headers(extraHeaders);
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(null, { status, headers });
}

function dnsResponse(body: Uint8Array, status = 200, cacheMaxAge = 0): Response {
  const headers: Record<string, string> = {
    "Content-Type": DNS_CONTENT_TYPE,
    "X-Content-Type-Options": "nosniff"
  };
  // 含 ECS 视角的解析结果不可跨用户共享，必须用 private
  headers["Cache-Control"] = cacheMaxAge > 0 ? `private, max-age=${cacheMaxAge}` : "no-store";
  return new Response(toArrayBuffer(body), { status, headers });
}

function contentTypeIsDns(request: Request): boolean {
  const value = request.headers.get("content-type");
  if (value === null) return false;
  return value.split(";", 1)[0]?.trim().toLowerCase() === DNS_CONTENT_TYPE;
}

function decodeBase64Url(value: string): Uint8Array | null {
  if (
    value.length === 0 ||
    value.length > Math.ceil(MAX_REQUEST_BYTES * 4 / 3) + 4 ||
    !/^[A-Za-z0-9_-]+={0,2}$/.test(value) ||
    value.length % 4 === 1
  ) {
    return null;
  }
  const unpadded = value.replace(/=+$/, "");
  const padding = "=".repeat((4 - (unpadded.length % 4)) % 4);
  try {
    const decoded = atob(unpadded.replace(/-/g, "+").replace(/_/g, "/") + padding);
    if (decoded.length > MAX_REQUEST_BYTES) return null;
    const output = new Uint8Array(decoded.length);
    for (let i = 0; i < decoded.length; i += 1) output[i] = decoded.charCodeAt(i);
    return output;
  } catch {
    return null;
  }
}

async function readDnsRequest(request: Request, config: WorkerConfig): Promise<Response | Uint8Array> {
  const url = new URL(request.url);
  if (url.pathname !== config.path) return emptyResponse(404);

  if (request.method === "GET") {
    const values = url.searchParams.getAll("dns");
    if (values.length !== 1 || [...url.searchParams.keys()].some((key) => key !== "dns")) {
      return emptyResponse(400);
    }
    const decoded = decodeBase64Url(values[0] ?? "");
    return decoded ?? emptyResponse(400);
  }

  if (request.method === "POST") {
    if (url.search !== "") return emptyResponse(400);
    if (!contentTypeIsDns(request)) return emptyResponse(415);
    const declaredLength = request.headers.get("content-length");
    if (declaredLength !== null) {
      const parsed = Number(declaredLength);
      if (!Number.isFinite(parsed) || parsed < 0 || parsed > MAX_REQUEST_BYTES) {
        return emptyResponse(413);
      }
    }
    const buffer = await request.arrayBuffer();
    if (buffer.byteLength > MAX_REQUEST_BYTES) return emptyResponse(413);
    if (buffer.byteLength === 0) return emptyResponse(400);
    return new Uint8Array(buffer);
  }

  return emptyResponse(405, { Allow: "GET, POST" });
}

async function fetchUpstream(url: string, query: Uint8Array, externalSignal?: AbortSignal): Promise<Uint8Array> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
  const forwardAbort = (): void => controller.abort();
  externalSignal?.addEventListener("abort", forwardAbort, { once: true });
  try {
    let response: Response;
    try {
      response = await fetch(url, {
        method: "POST",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          Accept: DNS_CONTENT_TYPE,
          "Content-Type": DNS_CONTENT_TYPE
        },
        body: toArrayBuffer(query)
      });
    } catch (error) {
      throw new UpstreamFailure(
        controller.signal.aborted ? "timeout" : "network_error",
        safeFetchErrorDetail(error)
      );
    }
    if (!response.ok) throw new UpstreamFailure(`http_status_${response.status}`);
    const type = response.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
    if (type !== DNS_CONTENT_TYPE) throw new UpstreamFailure("invalid_content_type");
    const declaredLength = response.headers.get("content-length");
    if (declaredLength !== null && Number(declaredLength) > MAX_RESPONSE_BYTES) {
      throw new UpstreamFailure("response_too_large");
    }
    let buffer: ArrayBuffer;
    try {
      buffer = await response.arrayBuffer();
    } catch (error) {
      throw new UpstreamFailure(
        controller.signal.aborted ? "timeout" : "response_read_error",
        safeFetchErrorDetail(error)
      );
    }
    if (buffer.byteLength < 12 || buffer.byteLength > MAX_RESPONSE_BYTES) {
      throw new UpstreamFailure("invalid_response_size");
    }
    return new Uint8Array(buffer);
  } finally {
    clearTimeout(timeout);
    externalSignal?.removeEventListener("abort", forwardAbort);
  }
}

interface UpstreamAttemptOutcome {
  ok: boolean;
  body?: Uint8Array;
  info?: DnsMessageInfo;
  reason?: string;
  detail?: string;
}

async function attemptUpstream(
  url: string,
  query: Uint8Array,
  parsed: DnsMessageInfo,
  controller: AbortController
): Promise<UpstreamAttemptOutcome> {
  try {
    const upstreamBody = await fetchUpstream(url, query, controller.signal);
    const upstreamInfo = validateUpstreamResponse(upstreamBody, parsed);
    if ((upstreamInfo.flags & 0x000f) === 2) {
      return { ok: false, reason: "dns_servfail" };
    }
    return { ok: true, body: upstreamBody, info: upstreamInfo };
  } catch (error) {
    const diagnostic = upstreamFailureDiagnostic(error);
    return diagnostic.detail === undefined
      ? { ok: false, reason: diagnostic.reason }
      : { ok: false, reason: diagnostic.reason, detail: diagnostic.detail };
  }
}

interface UpstreamAnswer {
  body: Uint8Array;
  info: DnsMessageInfo;
  elapsedMs: number;
}

// 对冲请求：主路先发，HEDGE_DELAY_MS 内未应答即启动备路，先到的有效答案获胜，
// 淘汰未决请求。主路快速失败时立即补位，不空等对冲窗口。
async function resolveFromUpstreams(
  group: "domestic" | "global",
  upstreams: readonly [string, string],
  query: Uint8Array,
  parsed: DnsMessageInfo
): Promise<UpstreamAnswer | null> {
  const startedAt = Date.now();
  return await new Promise((resolve) => {
    let settled = false;
    let started = 0;
    let inflight = 0;
    const controllers: AbortController[] = [];
    const hedge = upstreams.length > 1
      ? setTimeout(() => {
          if (!settled) startNext();
        }, HEDGE_DELAY_MS)
      : undefined;

    const finish = (answer: UpstreamAnswer | null): void => {
      if (settled) return;
      settled = true;
      if (hedge !== undefined) clearTimeout(hedge);
      for (const controller of controllers) controller.abort();
      resolve(answer);
    };

    const startNext = (): void => {
      const url = upstreams[started];
      if (url === undefined) return;
      const role = started === 0 ? "primary" : "fallback";
      started += 1;
      inflight += 1;
      const controller = new AbortController();
      controllers.push(controller);
      void attemptUpstream(url, query, parsed, controller).then((outcome) => {
        inflight -= 1;
        if (settled) return;
        if (outcome.ok && outcome.body !== undefined && outcome.info !== undefined) {
          finish({ body: outcome.body, info: outcome.info, elapsedMs: Date.now() - startedAt });
          return;
        }
        logUpstreamFailure(group, role, {
          reason: outcome.reason ?? "unexpected_error",
          ...(outcome.detail !== undefined ? { detail: outcome.detail } : {})
        });
        // 主路快速失败时立即补位启动下一路；全部失败且无在途请求才判定耗尽
        startNext();
        if (inflight === 0) finish(null);
      });
    };

    startNext();
  });
}

// 按配置生成拦截响应：nxdomain（默认）/ zeroip（A/AAAA 记 sinkhole，其余 NOERROR 空）/ empty
function buildBlockedBody(
  query: Uint8Array,
  config: WorkerConfig,
  question: DnsQuestion
): Uint8Array {
  if (config.adblockResponse === "zeroip") {
    const sinkhole = buildSinkholeResponse(query, question);
    if (sinkhole !== null) return sinkhole;
    return buildDnsError(query, 0, question);
  }
  if (config.adblockResponse === "empty") {
    return buildDnsError(query, 0, question);
  }
  return buildNxdomainWithSoa(query, question);
}

// CNAME 链检查：追踪域名常借品牌域名 CNAME 伪装，逐级核对黑/白名单。
// 链上任一成员命中白名单即整链放行；否则返回第一个命中的黑名单成员。
function firstBlockedCname(
  lists: AdBlockLists,
  info: DnsMessageInfo,
  message: Uint8Array
): string | null {
  const targets = cnameChainTargets(info, message);
  let blocked: string | null = null;
  for (const target of targets) {
    const verdict = classifyDomain(lists, target);
    if (verdict === "allow") return null;
    if (verdict === "block" && blocked === null) blocked = target;
  }
  return blocked;
}

// 过期条目的 stale-while-revalidate：立即用旧值应答后，后台按完整管线重新解析并回填缓存
function kickStaleRefresh(
  cacheKey: string,
  env: Env,
  config: WorkerConfig,
  ctx: WaitUntil,
  originalQuery: Uint8Array,
  parsed: DnsMessageInfo,
  subnet: EcsSubnet | null,
  domestic: boolean
): void {
  if (refreshInflight.has(cacheKey)) return;
  refreshInflight.add(cacheKey);
  const task = (async () => {
    try {
      // 复用主路已按 config 选定（含 ECH 路由）的分组与有效子网，避免后台刷新重新查规则表。
      // 先让出若干微任务，确保 stale 应答先交还调用方，后台刷新不占用主路时间。
      for (let i = 0; i < 4; i += 1) await Promise.resolve();
      const forwardedQuery = rewriteEcs(originalQuery, parsed, subnet);
      const result = await resolveFromUpstreams(
        domestic ? "domestic" : "global",
        domestic ? config.domesticUrls : config.globalUrls,
        forwardedQuery,
        parsed
      );
      if (result === null) return;
      recordUpstreamLatency(result.elapsedMs);
      const lists = await getAdLists(env);
      const adVersion = lists?.block?.version ?? null;
      if (lists !== null) {
        const chainBlocked = firstBlockedCname(lists, result.info, result.body);
        if (chainBlocked !== null) {
          // 域名在条目存续期间被列入黑名单：把拦截结论顶掉旧缓存，
          // 否则每次过期都要为同一个伪装域名再打一次上游
          recordBlocked(chainBlocked);
          const blockedBody = buildBlockedBody(originalQuery, config, parsed.question);
          dnsCacheSet(cacheKey, blockedBody, BLOCKED_CACHE_TTL, adVersion);
          edgeCachePut(cacheKey, blockedBody, BLOCKED_CACHE_TTL, adVersion, ctx);
          return;
        }
      }
      const ttl = clampTtl(minAnswerTtl(result.info) ?? CACHE_DEFAULT_TTL);
      dnsCacheSet(cacheKey, result.body, ttl, adVersion);
      edgeCachePut(cacheKey, result.body, ttl, adVersion, ctx);
    } catch {
      // 后台刷新失败保持静默，旧条目继续可用直到滑出 stale 窗口。
    } finally {
      refreshInflight.delete(cacheKey);
    }
  })();
  ctx.waitUntil(task);
}

function clampTtl(ttl: number): number {
  if (ttl < CACHE_MIN_TTL) return CACHE_MIN_TTL;
  if (ttl > CACHE_MAX_TTL) return CACHE_MAX_TTL;
  return ttl;
}

// 一次回源的完整后处理：上游应答 → CNAME/HTTPS 链拦截 → 写缓存。
// 相同 cacheKey 的并发请求共享这个 Promise，只替换各自的 DNS 事务 ID。
async function resolveAndCache(
  cacheKey: string,
  env: Env,
  config: WorkerConfig,
  originalQuery: Uint8Array,
  parsed: DnsMessageInfo,
  forwardedQuery: Uint8Array,
  adLists: AdBlockLists | null,
  adVersion: string | null,
  domestic: boolean,
  ctx?: WaitUntil
): Promise<DnsFetchOutcome | null> {
  const group = domestic ? "domestic" : "global";
  const result = await resolveFromUpstreams(
    group,
    domestic ? config.domesticUrls : config.globalUrls,
    forwardedQuery,
    parsed
  );
  if (result === null) return null;
  recordUpstreamLatency(result.elapsedMs);

  if (adLists !== null) {
    const chainBlocked = firstBlockedCname(adLists, result.info, result.body);
    if (chainBlocked !== null) {
      recordBlocked(chainBlocked);
      const blockedBody = buildBlockedBody(originalQuery, config, parsed.question);
      dnsCacheSet(cacheKey, blockedBody, BLOCKED_CACHE_TTL, adVersion);
      edgeCachePut(cacheKey, blockedBody, BLOCKED_CACHE_TTL, adVersion, ctx);
      return { body: blockedBody, maxAge: BLOCKED_CACHE_TTL };
    }
  }

  const ttl = clampTtl(minAnswerTtl(result.info) ?? CACHE_DEFAULT_TTL);
  dnsCacheSet(cacheKey, result.body, ttl, adVersion);
  edgeCachePut(cacheKey, result.body, ttl, adVersion, ctx);
  return { body: result.body, maxAge: ttl };
}

async function handleDns(
  request: Request,
  env: Env,
  config: WorkerConfig,
  ctx?: WaitUntil
): Promise<Response> {
  const readResult = await readDnsRequest(request, config);
  if (readResult instanceof Response) return readResult;
  const originalQuery = readResult;

  let parsed;
  try {
    parsed = parseDnsMessage(originalQuery);
  } catch {
    return dnsResponse(buildDnsError(originalQuery, 1));
  }
  recordQuery();

  if (BLOCKED_QTYPES.has(parsed.question.type)) {
    return dnsResponse(buildDnsError(originalQuery, 5, parsed.question));
  }

  const qname = parsed.question.name.ruleName;
  // SVCB/HTTPS 走 global 上游以保留完整 ECH 参数；此时无需查国内规则表。
  const skipRulesForEch =
    config.echGlobalHttps && (parsed.question.type === 64 || parsed.question.type === 65);
  const forcedDomestic = qname !== null && isForcedDomestic(qname, config.forceDomesticDomains);
  const needsRules = !skipRulesForEch && qname !== null && !forcedDomestic;

  // 冷启动并发拉取广告表与国内规则表，将 5 步串行 KV 瀑布压缩为 2 步
  const rulesPromise = needsRules ? ensureRules(env).catch(() => null) : null;
  let adLists: AdBlockLists | null = null;
  if (config.adblockEnabled && qname !== null) {
    adLists = await ensureAdLists(env);
    if (adLists !== null && classifyDomain(adLists, qname) === "block") {
      if (rulesPromise !== null && ctx !== undefined) {
        ctx.waitUntil(rulesPromise);
      }
      recordBlocked(qname);
      return dnsResponse(
        buildBlockedBody(originalQuery, config, parsed.question),
        200,
        BLOCKED_CACHE_TTL
      );
    }
  }
  const adVersion = adLists?.block?.version ?? null;

  let domestic: boolean;
  if (skipRulesForEch || qname === null) {
    domestic = false;
  } else if (forcedDomestic) {
    domestic = true;
  } else {
    const rules = rulesPromise !== null ? await rulesPromise : await ensureRules(env);
    domestic = rules !== null && isDomesticDomain(rules, qname);
  }
  // 测试环境或直接 fetch 构造的请求可能没有 Cloudflare 的 cf 元数据。
  const country = (request.cf as { country?: string } | undefined)?.country;

  let clientSubnet: EcsSubnet | null = null;
  try {
    // Cloudflare 边缘权威头 CF-Connecting-IP 优先，防止客户端伪造 X-Forwarded-For 污染 ECS 与缓存
    const ip =
      clientIpFromSingleHeader(request.headers.get("cf-connecting-ip")) ??
      clientIpFromXff(request.headers.get("x-forwarded-for"));
    clientSubnet = subnetForEcs(ip, ECS_IPV4_PREFIX, ECS_IPV6_PREFIX);
  } catch {
    return dnsResponse(buildDnsError(originalQuery, 2, parsed.question));
  }

  // 国内域名经海外代理访问时，XFF 是代理出口 IP：有兜底配置就改用国内视角；
  // 海外域名在大陆直连时不注入大陆 ECS，避免海外 CDN 把流量调度回大陆。
  let effectiveSubnet: EcsSubnet | null;
  if (domestic) {
    effectiveSubnet =
      config.domesticEcsFallback !== null && country !== undefined && country !== "CN"
        ? config.domesticEcsFallback
        : clientSubnet;
  } else {
    effectiveSubnet = country === "CN" ? null : clientSubnet;
  }
  // 缓存键必须跟随实际注入的 ECS，不同视角不得共享 CDN 解析结果。
  const subnetKey = subnetKeyOf(effectiveSubnet);
  const cacheKey = dnsCacheKey(parsed, dnssecDo(parsed), subnetKey);

  // 缓存命中 / stale-while-revalidate
  let entry = cacheKey === "" ? undefined : dnsCache.get(cacheKey);
  // 拦截表版本变了就整体作废，避免继续用旧判定
  if (entry !== undefined && entry.adVersion !== adVersion) {
    dnsCacheDelete(cacheKey);
    entry = undefined;
  }
  const now = Date.now();
  if (entry !== undefined) {
    if (now <= entry.expiresAt) {
      recordCacheHit();
      // 命中即刷新活跃序，避免热点域名被 FIFO 误逐（Map 的 delete+set 移到尾部）。
      if (cacheKey !== "") {
        dnsCache.delete(cacheKey);
        dnsCache.set(cacheKey, entry);
      }
      const remaining = Math.max(1, Math.ceil((entry.expiresAt - now) / 1000));
      return dnsResponse(withTransactionId(entry.body, originalQuery), 200, remaining);
    }
    if (now <= entry.staleUntil) {
      recordCacheHit(true);
      if (ctx !== undefined) {
        kickStaleRefresh(
          cacheKey,
          env,
          config,
          ctx,
          originalQuery,
          parsed,
          effectiveSubnet,
          domestic
        );
      }
      return dnsResponse(withTransactionId(entry.body, originalQuery), 200);
    }
    dnsCacheDelete(cacheKey);
  }

  // L1 内存缓存未命中时查 PoP 级 L2 边缘缓存（caches.default），避免 Isolate 重启后反复回源
  if (cacheKey !== "") {
    const edgeEntry = await edgeCacheGet(cacheKey, adVersion);
    if (edgeEntry !== null) {
      if (now <= edgeEntry.expiresAt) {
        dnsCacheInsert(cacheKey, edgeEntry);
        recordCacheHit();
        const remaining = Math.max(1, Math.ceil((edgeEntry.expiresAt - now) / 1000));
        return dnsResponse(withTransactionId(edgeEntry.body, originalQuery), 200, remaining);
      }
      if (now <= edgeEntry.staleUntil) {
        dnsCacheInsert(cacheKey, edgeEntry);
        recordCacheHit(true);
        if (ctx !== undefined) {
          kickStaleRefresh(
            cacheKey,
            env,
            config,
            ctx,
            originalQuery,
            parsed,
            effectiveSubnet,
            domestic
          );
        }
        return dnsResponse(withTransactionId(edgeEntry.body, originalQuery), 200);
      }
    }
  }

  let forwardedQuery: Uint8Array;
  try {
    forwardedQuery = rewriteEcs(originalQuery, parsed, effectiveSubnet);
  } catch (error) {
    if (error instanceof DnsFormatError) {
      return dnsResponse(buildDnsError(originalQuery, 1, parsed.question));
    }
    return dnsResponse(buildDnsError(originalQuery, 2, parsed.question));
  }

  let shared = cacheKey === "" ? undefined : inflightQueries.get(cacheKey);
  if (shared === undefined) {
    shared = resolveAndCache(
      cacheKey,
      env,
      config,
      originalQuery,
      parsed,
      forwardedQuery,
      adLists,
      adVersion,
      domestic,
      ctx
    );
    if (cacheKey !== "") inflightQueries.set(cacheKey, shared);
  }
  let outcome: DnsFetchOutcome | null;
  try {
    outcome = await shared;
  } finally {
    if (cacheKey !== "" && inflightQueries.get(cacheKey) === shared) {
      inflightQueries.delete(cacheKey);
    }
  }
  if (outcome === null) {
    return dnsResponse(buildDnsError(originalQuery, 2, parsed.question));
  }
  return dnsResponse(withTransactionId(outcome.body, originalQuery), 200, outcome.maxAge);
}

async function handleRequestInner(request: Request, env: Env, ctx?: WaitUntil): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === "/stats") {
    return handleStatsRequest(request, env);
  }
  const expectedPath = env.DOH_PATH ?? "/doh";

  // 非 DoH 路径直接返回空 404，不向公网扫描器暴露端点路径与协议提示
  if (url.pathname !== expectedPath) {
    return emptyResponse(404);
  }

  let config: WorkerConfig;
  try {
    config = readConfig(env);
  } catch {
    let query = new Uint8Array();
    if (request.method === "POST") {
      try {
        const buffer = await request.arrayBuffer();
        if (buffer.byteLength <= MAX_REQUEST_BYTES) query = new Uint8Array(buffer);
      } catch {
        // 配置错误时也只返回 DNS 或空响应，不泄露具体环境变量。
      }
    }
    return dnsResponse(buildDnsError(query, 2));
  }
  const response = await handleDns(request, env, config, ctx);
  maybeFlushStats(env, ctx);
  return response;
}

// 最外层兜底：客户端切网中途断连等异常不应变成 Worker 未捕获异常（1101）。
// 告警不记录域名、IP 或 URL，避免把用户数据带进日志。
export async function handleRequest(request: Request, env: Env, ctx?: WaitUntil): Promise<Response> {
  try {
    return await handleRequestInner(request, env, ctx);
  } catch {
    console.warn("doh_unhandled_error");
    return emptyResponse(500);
  }
}

export async function runScheduledTasks(env: Env): Promise<void> {
  const tasks: Promise<unknown>[] = [updateRules(env), flushStats(env), cleanupStats(env)];
  // external 模式下规则由 CI 直推 KV，Cron 不再下载/解析，广告更新 CPU 为 0
  if (!isExternalAdSync(env)) tasks.push(updateAdList(env));
  await Promise.allSettled(tasks);
}

export { resetDnsCacheForTest, resetStatsForTest, resetAdListCacheForTest };

export default {
  fetch(request: Request, env: Env, ctx?: WaitUntil): Promise<Response> {
    return handleRequest(request, env, ctx);
  },

  scheduled(
    _controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext
  ): void {
    ctx.waitUntil(
      runScheduledTasks(env)
    );
  }
} satisfies ExportedHandler<Env>;

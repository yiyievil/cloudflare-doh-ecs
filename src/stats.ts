// 拦截效果统计：isolate 内存计数，低频快照到 KV（按 isolate 分 key 避免写冲突），
// /stats 读取时合并。只记录聚合计数与被拦截域名，不落完整查询日志，与项目隐私原则一致。
import type { Env, WaitUntil } from "./types";

const STATS_PREFIX = "stats:";
const STATS_FLUSH_INTERVAL_MS = 15 * 60 * 1000;
const STATS_TOP_LIMIT = 50;
const STATS_TOP_MAP_LIMIT = 200;
const STATS_MAX_AGE_DAYS = 14;
// Workers Free 单次调用最多 50 次 subrequest：为 list + get/delete 留足安全余量
const STATS_MAX_READ_KEYS = 40;
const STATS_MAX_DELETE_PER_RUN = 40;
const STATS_BATCH_SIZE = 10;
const statsEncoder = new TextEncoder();

interface StatsState {
  currentDate: string;
  total: number;
  blocked: number;
  top: Map<string, number>;
  cacheHits: number;
  staleServed: number;
  upstreamMs: number;
  upstreamCount: number;
  lastFlushAt: number;
  dirty: boolean;
}

// 注意：不能写成 state.isolateId = crypto.randomUUID()。
// Workers 禁止在 global scope 生成随机值（deploy 时报 10021 Disallowed operation），
// 只能在 handler 里首次用到时惰性生成。
let isolateId: string | null = null;

function currentIsolateId(): string {
  if (isolateId === null) isolateId = crypto.randomUUID();
  return isolateId;
}

const state: StatsState = {
  currentDate: "",
  total: 0,
  blocked: 0,
  top: new Map<string, number>(),
  cacheHits: 0,
  staleServed: 0,
  upstreamMs: 0,
  upstreamCount: 0,
  lastFlushAt: 0,
  dirty: false
};

function ensureCurrentDate(): void {
  const today = dateKey();
  if (state.currentDate === "") {
    state.currentDate = today;
    return;
  }
  if (state.currentDate !== today) {
    // 跨日后重置内存计数，避免前一日累计值重复写入次日 key
    state.currentDate = today;
    state.total = 0;
    state.blocked = 0;
    state.top.clear();
    state.cacheHits = 0;
    state.staleServed = 0;
    state.upstreamMs = 0;
    state.upstreamCount = 0;
    state.dirty = false;
  }
}

const noStoreHeaders: Record<string, string> = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff"
};

export function recordQuery(): void {
  ensureCurrentDate();
  state.total += 1;
  state.dirty = true;
}

export function recordBlocked(domain: string): void {
  ensureCurrentDate();
  state.blocked += 1;
  if (state.top.size < STATS_TOP_MAP_LIMIT || state.top.has(domain)) {
    state.top.set(domain, (state.top.get(domain) ?? 0) + 1);
  }
  state.dirty = true;
}

export function recordCacheHit(stale = false): void {
  ensureCurrentDate();
  state.cacheHits += 1;
  if (stale) state.staleServed += 1;
  state.dirty = true;
}

export function recordUpstreamLatency(ms: number): void {
  ensureCurrentDate();
  state.upstreamMs += ms;
  state.upstreamCount += 1;
  state.dirty = true;
}

function dateKey(now = Date.now()): string {
  return new Date(now).toISOString().slice(0, 10);
}

function topEntries(map: Map<string, number>): [string, number][] {
  return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, STATS_TOP_LIMIT);
}

// 把当前 isolate 的计数写入 KV。key 按「日期:isolate」隔离，多 isolate 写入互不覆盖。
export async function flushStats(env: Env): Promise<void> {
  if (!state.dirty) return;
  const day = state.currentDate || dateKey();
  const key = `${STATS_PREFIX}${day}:${currentIsolateId()}`;
  const payload = {
    total: state.total,
    blocked: state.blocked,
    cacheHits: state.cacheHits,
    staleServed: state.staleServed,
    upstreamMs: Math.round(state.upstreamMs),
    upstreamCount: state.upstreamCount,
    top: topEntries(state.top),
    updatedAt: new Date().toISOString()
  };
  await env.RULES_KV.put(key, JSON.stringify(payload));
  state.dirty = false;
}

export function maybeFlushStats(env: Env, ctx?: WaitUntil): void {
  if (!state.dirty || ctx === undefined) return;
  const now = Date.now();
  if (now - state.lastFlushAt < STATS_FLUSH_INTERVAL_MS) return;
  state.lastFlushAt = now;
  ctx.waitUntil(flushStats(env).catch(() => undefined));
}

interface StatsPage {
  keys: { name: string }[];
  list_complete: boolean;
  cursor?: string;
}

async function listStatsKeys(env: Env): Promise<string[]> {
  const names: string[] = [];
  let cursor: string | null = null;
  do {
    const page: StatsPage = await env.RULES_KV.list({
      prefix: STATS_PREFIX,
      cursor
    });
    for (const key of page.keys) names.push(key.name);
    cursor = page.list_complete ? null : (page.cursor ?? null);
  } while (cursor !== null);
  return names;
}

function extractHeaderToken(request: Request): string | null {
  const headerToken = request.headers.get("x-stats-token");
  if (headerToken !== null && headerToken.length > 0) return headerToken;
  const auth = request.headers.get("authorization");
  if (auth !== null && auth.toLowerCase().startsWith("bearer ")) {
    const bearer = auth.slice(7).trim();
    if (bearer.length > 0) return bearer;
  }
  return null;
}

async function constantTimeTokenEqual(expected: string, provided: string): Promise<boolean> {
  const [aBuf, bBuf] = await Promise.all([
    crypto.subtle.digest("SHA-256", statsEncoder.encode(expected)),
    crypto.subtle.digest("SHA-256", statsEncoder.encode(provided))
  ]);
  const a = new Uint8Array(aBuf);
  const b = new Uint8Array(bBuf);
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export async function handleStatsRequest(request: Request, env: Env): Promise<Response> {
  const token = env.STATS_TOKEN;
  if (token === undefined || token.length === 0) {
    return new Response(null, { status: 404, headers: noStoreHeaders });
  }
  // 仅允许通过 Header（X-Stats-Token 或 Authorization: Bearer）传递，禁止 URL query 泄露
  const provided = extractHeaderToken(request);
  if (provided === null || !(await constantTimeTokenEqual(token, provided))) {
    return new Response(null, { status: 404, headers: noStoreHeaders });
  }

  const allKeys = await listStatsKeys(env);
  const selectedKeys = allKeys.sort().reverse().slice(0, STATS_MAX_READ_KEYS);
  const totals = { total: 0, blocked: 0, cacheHits: 0, staleServed: 0, upstreamMs: 0, upstreamCount: 0, isolates: 0 };
  const top = new Map<string, number>();

  for (let i = 0; i < selectedKeys.length; i += STATS_BATCH_SIZE) {
    const batch = selectedKeys.slice(i, i + STATS_BATCH_SIZE);
    const results = await Promise.all(
      batch.map(async (name): Promise<unknown> => {
        try {
          return await env.RULES_KV.get(name, "json");
        } catch {
          return null; // 单条快照损坏不影响整体聚合。
        }
      })
    );
    for (const raw of results) {
      if (raw === null || typeof raw !== "object") continue;
      const entry = raw as {
        total?: unknown; blocked?: unknown; cacheHits?: unknown; staleServed?: unknown;
        upstreamMs?: unknown; upstreamCount?: unknown; top?: unknown;
      };
      if (typeof entry.total === "number") totals.total += entry.total;
      if (typeof entry.blocked === "number") totals.blocked += entry.blocked;
      if (typeof entry.cacheHits === "number") totals.cacheHits += entry.cacheHits;
      if (typeof entry.staleServed === "number") totals.staleServed += entry.staleServed;
      if (typeof entry.upstreamMs === "number") totals.upstreamMs += entry.upstreamMs;
      if (typeof entry.upstreamCount === "number") totals.upstreamCount += entry.upstreamCount;
      if (Array.isArray(entry.top)) {
        for (const item of entry.top) {
          if (Array.isArray(item) && typeof item[0] === "string" && typeof item[1] === "number") {
            top.set(item[0], (top.get(item[0]) ?? 0) + item[1]);
          }
        }
      }
      totals.isolates += 1;
    }
  }
  const body = JSON.stringify(
    {
      ...totals,
      truncated: allKeys.length > selectedKeys.length,
      upstreamAvgMs:
        totals.upstreamCount > 0 ? Math.round(totals.upstreamMs / totals.upstreamCount) : 0,
      cacheHitRate: totals.total > 0 ? Math.round((totals.cacheHits / totals.total) * 100) : 0,
      top: topEntries(top)
    },
    null,
    2
  );
  return new Response(body, {
    status: 200,
    headers: { ...noStoreHeaders, "Content-Type": "application/json" }
  });
}

// Cron 调用：清理超过保留期的统计快照（单次受限于 Free 50 subrequest 上限）。
export async function cleanupStats(env: Env): Promise<number> {
  const cutoff = new Date(Date.now() - STATS_MAX_AGE_DAYS * 86_400_000)
    .toISOString()
    .slice(0, 10);
  const expired = (await listStatsKeys(env))
    .filter((name) => name.slice(STATS_PREFIX.length, STATS_PREFIX.length + 10) < cutoff)
    .slice(0, STATS_MAX_DELETE_PER_RUN);
  let deleted = 0;
  for (let i = 0; i < expired.length; i += STATS_BATCH_SIZE) {
    const batch = expired.slice(i, i + STATS_BATCH_SIZE);
    const outcomes = await Promise.all(
      batch.map(async (name) => {
        try {
          await env.RULES_KV.delete(name);
          return 1;
        } catch {
          return 0;
        }
      })
    );
    for (const n of outcomes) deleted += n;
  }
  return deleted;
}

export function resetStatsForTest(): void {
  isolateId = null;
  state.currentDate = "";
  state.total = 0;
  state.blocked = 0;
  state.top = new Map<string, number>();
  state.cacheHits = 0;
  state.staleServed = 0;
  state.upstreamMs = 0;
  state.upstreamCount = 0;
  state.lastFlushAt = 0;
  state.dirty = false;
}

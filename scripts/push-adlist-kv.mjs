#!/usr/bin/env node
// 把构建好的拦截列表直接推到 Cloudflare KV（零依赖，Node 18+ 原生 fetch）。
//
// 之所以放在 CI 里做，是因为 Worker 端做同样的事要付 CPU：
//   下载 5 MB + 回读校验 + 两次 sha256 ≈ 45 ms，Free 套餐单次只有 10 ms。
// 挪到 Actions 后，Worker 的日常更新 CPU 是 0——它只在查询时才读 KV。
//
// 写入流程与 src/adlist.ts 的 commitAdList 完全一致（同一套 manifest 原子切换）：
//   1. 读 adlist:active，版本号与字节数都对上就直接 unchanged 退出；
//   2. 上传 adlist:data:<sha256>（原始二进制）；
//   3. 回读校验字节数与 sha256，KV 最终一致导致的短暂 404/5xx 按阶梯退避重试 —— 完整性检查留在 CI，不烧 Worker CPU；
//   4. 写 manifest，完成原子切换；
//   5. 清理被挤出窗口的旧版本，失败只告警。
//
// 用法：
//   CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ACCOUNT_ID=... \
//     node scripts/push-adlist-kv.mjs dist/adlist.txt
//
// 环境变量：
//   CLOUDFLARE_API_TOKEN        必填，需要 Workers KV Storage 编辑权限
//   CLOUDFLARE_ACCOUNT_ID       必填
//   CLOUDFLARE_KV_NAMESPACE_ID  可选，缺省时从 wrangler.jsonc 的 RULES_KV 读取

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const API_BASE = "https://api.cloudflare.com/client/v4";
const DATA_KEY_PREFIX = "adlist:data:";
const MANIFEST_KEY = "adlist:active";
const REQUEST_TIMEOUT_MS = 60_000;
// Cloudflare KV 对不存在的键有约 60 秒负缓存：PUT 后立刻 GET 可能把 404 缓存住。
// 先等 5 秒再读；后续重试总跨度 95 秒，合计覆盖 100 秒，确保负缓存过期后能读回。
const READBACK_INITIAL_DELAY_MS = 5000;
const READBACK_ATTEMPTS = 5;
const READBACK_BACKOFF_MS = [15000, 20000, 30000, 30000];

function fail(message) {
  console.error(`[kv] ${message}`);
  process.exitCode = 1;
  throw new Error(message);
}

function readNamespaceFromWrangler() {
  const path = resolve(process.cwd(), "wrangler.jsonc");
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return "";
  }
  // 只取 RULES_KV 那一条绑定里的 id，避免误抓别处的 id
  const match = /"binding"\s*:\s*"RULES_KV"[\s\S]{0,120}?"id"\s*:\s*"([^"]+)"/.exec(text);
  return match?.[1] ?? "";
}

let token = "";
let accountId = "";
let namespaceId = "";

// 凭据校验放在 main 里：模块顶层抛异常会变成 unhandled exception，日志是难看的堆栈
function loadCredentials() {
  token = (process.env.CLOUDFLARE_API_TOKEN ?? "").trim();
  accountId = (process.env.CLOUDFLARE_ACCOUNT_ID ?? "").trim();
  namespaceId = (process.env.CLOUDFLARE_KV_NAMESPACE_ID ?? "").trim();
  if (token === "" || accountId === "") {
    if (process.env.GITHUB_ACTIONS === "true") {
      console.log("[kv] 未配置 CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID，跳过 KV 直推");
      return false;
    }
    if (token === "") fail("缺少 CLOUDFLARE_API_TOKEN");
    fail("缺少 CLOUDFLARE_ACCOUNT_ID");
  }
  if (namespaceId === "") namespaceId = readNamespaceFromWrangler();
  if (namespaceId === "") {
    fail("缺少 CLOUDFLARE_KV_NAMESPACE_ID，且无法从 wrangler.jsonc 读到 RULES_KV 的 id");
  }
  return true;
}

const valuesUrl = (key) =>
  `${API_BASE}/accounts/${accountId}/storage/kv/namespaces/${namespaceId}/values/${encodeURIComponent(key)}`;

async function describeFailure(response) {
  let detail = "";
  try {
    const text = await response.text();
    const parsed = JSON.parse(text);
    const messages = Array.isArray(parsed?.errors)
      ? parsed.errors.map((item) => item?.message ?? JSON.stringify(item))
      : [];
    detail = messages.join("; ") || text.slice(0, 200);
  } catch {
    detail = "";
  }
  return `HTTP ${response.status}${detail === "" ? "" : ` — ${detail}`}`;
}

// 底层 GET：把状态与正文分开返回，便于回读校验区分「暂未就绪」与「内容已损坏」。
async function kvGetRaw(key) {
  const response = await fetch(valuesUrl(key), {
    method: "GET",
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  });
  if (response.status === 404) return { status: 404, bytes: null };
  if (!response.ok) {
    return { status: response.status, bytes: null, detail: await describeFailure(response) };
  }
  return { status: 200, bytes: new Uint8Array(await response.arrayBuffer()) };
}

// 读原始值；404 返回 null（首次写入时 manifest 就是 404）
async function kvGet(key) {
  const result = await kvGetRaw(key);
  if (result.status === 404) return null;
  if (result.status !== 200 || result.bytes === null) {
    fail(`读取 ${key} 失败：${result.detail ?? `HTTP ${result.status}`}`);
  }
  return result.bytes;
}

async function kvPut(key, body, contentType) {
  const response = await fetch(valuesUrl(key), {
    method: "PUT",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": contentType
    },
    body,
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  });
  if (!response.ok) fail(`写入 ${key} 失败：${await describeFailure(response)}`);
}

// 删除失败抛出普通异常：调用方决定是告警还是阻断（清理旧版本只告警）
async function kvDelete(key) {
  const response = await fetch(valuesUrl(key), {
    method: "DELETE",
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
  });
  if (!response.ok) throw new Error(`删除 ${key} 失败：${await describeFailure(response)}`);
}

// 回读校验专用：404 / 5xx / 网络错误视为最终一致性暂态，按阶梯退避重试；
// 200 之后交给调用方校验字节数与 sha256，内容损坏不会被重试掩盖。
async function readBackWithRetry(key) {
  let lastReason = "";
  for (let attempt = 1; attempt <= READBACK_ATTEMPTS; attempt += 1) {
    let result;
    try {
      result = await kvGetRaw(key);
    } catch (error) {
      // 瞬时网络错误（含超时）按暂态处理。
      lastReason = error instanceof Error ? error.message : String(error);
      if (attempt < READBACK_ATTEMPTS) {
        const waitMs = READBACK_BACKOFF_MS[attempt - 1] ?? 30_000;
        console.log(
          `[kv] 回读暂未就绪，${waitMs / 1000}s 后重试 (${attempt + 1}/${READBACK_ATTEMPTS})...`
        );
        await new Promise((done) => setTimeout(done, waitMs));
        continue;
      }
      break;
    }

    if (result.status === 200 && result.bytes !== null) return result.bytes;
    if (result.status !== 404 && result.status < 500) {
      // 4xx（非 404）是明确的请求/权限错误，重试没有意义。
      fail(`回读 ${key} 失败：${result.detail ?? `HTTP ${result.status}`}`);
    }
    lastReason = result.status === 404
      ? "读到空值（404）"
      : result.detail ?? `HTTP ${result.status}`;
    if (attempt < READBACK_ATTEMPTS) {
      const waitMs = READBACK_BACKOFF_MS[attempt - 1] ?? 30_000;
      console.log(
        `[kv] 回读暂未就绪，${waitMs / 1000}s 后重试 (${attempt + 1}/${READBACK_ATTEMPTS})...`
      );
      await new Promise((done) => setTimeout(done, waitMs));
    }
  }
  fail(`回读 ${key} 失败：${lastReason}`);
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function decodeText(bytes) {
  return new TextDecoder().decode(bytes);
}

async function main() {
  if (!loadCredentials()) return;
  const target = resolve(process.cwd(), process.argv[2] ?? "dist/adlist.txt");
  const buffer = readFileSync(target);
  if (buffer.byteLength === 0) fail(`${target} 是空文件`);
  const sha256 = sha256Hex(buffer);
  const version = `${DATA_KEY_PREFIX}${sha256}`;
  console.log(`[kv] ${target} → ${buffer.byteLength} 字节，sha256=${sha256}`);
  console.log(`[kv] namespace=${namespaceId} account=${accountId}`);

  const oldRaw = await kvGet(MANIFEST_KEY);
  let oldManifest = null;
  if (oldRaw !== null) {
    try {
      oldManifest = JSON.parse(decodeText(oldRaw));
    } catch {
      // manifest 损坏时不能静默覆盖：先让人看一眼
      fail(`${MANIFEST_KEY} 不是合法 JSON，拒绝覆盖`);
    }
  }
  if (
    oldManifest !== null &&
    oldManifest.active === version &&
    oldManifest.size === buffer.byteLength
  ) {
    console.log("[kv] unchanged —— KV 上已经是这一版");
    return;
  }

  await kvPut(version, buffer, "application/octet-stream");
  console.log(`[kv] 已上传 ${version}`);

  // 先让 KV 写入可见，避免刚 PUT 完就 GET 撞上 60 秒 404 负缓存。
  console.log(`[kv] 等待 ${READBACK_INITIAL_DELAY_MS / 1000}s 后回读校验...`);
  await new Promise((done) => setTimeout(done, READBACK_INITIAL_DELAY_MS));

  // 回读校验：完整性这件事放在 CI，Worker 冷启动才能不做 sha256
  const readback = await readBackWithRetry(version);
  if (readback.byteLength !== buffer.byteLength) {
    fail(`回读字节数不符：期望 ${buffer.byteLength}，实际 ${readback.byteLength}`);
  }
  if (sha256Hex(readback) !== sha256) fail("回读 sha256 不符，拒绝切换 manifest");
  console.log("[kv] 回读校验通过");

  const previous =
    oldManifest === null
      ? null
      : oldManifest.active === version
        ? (oldManifest.previous ?? null)
        : oldManifest.active;
  const manifest = {
    active: version,
    previous,
    sha256,
    size: buffer.byteLength,
    updatedAt: new Date().toISOString()
  };
  await kvPut(MANIFEST_KEY, Buffer.from(JSON.stringify(manifest), "utf8"), "application/json");
  console.log(`[kv] manifest 已切换：active=${version} previous=${previous ?? "null"}`);

  const obsolete = oldManifest?.previous;
  if (obsolete && obsolete !== version && obsolete !== previous) {
    try {
      await kvDelete(obsolete);
      console.log(`[kv] 已清理旧版本 ${obsolete}`);
    } catch (error) {
      // 清理失败不影响已经完成的原子切换，下次运行会继续尝试
      console.warn(`[kv] 清理旧版本 ${obsolete} 失败（忽略）：${error?.message ?? error}`);
    }
  }

  console.log("[kv] updated");
}

main().catch((error) => {
  if (process.exitCode !== 1) {
    console.error(`[kv] 失败：${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
});

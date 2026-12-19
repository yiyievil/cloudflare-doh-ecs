export interface Env {
  RULES_KV: KVNamespace;
  DOH_PATH?: string;
  DOMESTIC_DOH_URL?: string;
  DOMESTIC_FALLBACK_DOH_URL?: string;
  // 国内域名经海外代理访问 DoH 时使用的兜底 ECS 地址（单个公网 IPv4/IPv6）；
  // 缺省为空，此时沿用客户端真实来源 IP。
  DOMESTIC_ECS_FALLBACK?: string;
  GLOBAL_DOH_URL?: string;
  GLOBAL_FALLBACK_DOH_URL?: string;
  // 开启时 SVCB/HTTPS 查询强制走 global 上游，保留完整 ECH 参数。
  ECH_GLOBAL_HTTPS?: string;
  // 可选：强制走国内上游的域名后缀列表（空格/逗号分隔），缺省为空。
  FORCE_DOMESTIC_DOMAINS?: string;
  ADBLOCK_ENABLED?: string;
  ADBLOCK_LIST_URL?: string;
  ADBLOCK_EXTRA_BLOCKLIST?: string;
  ADBLOCK_ALLOWLIST?: string;
  ADBLOCK_RESPONSE?: string;
  // 开启后信任离线构建产物（已规范化/剪枝/排序），跳过 Worker 侧整条解析链，
  // 以适配 Free 套餐 10ms CPU 限制
  ADBLOCK_PREBUILT?: string;
  // "external"：规则由 GitHub Actions 直推 KV，Worker 既不下载也不自更新；
  // "worker"（默认）：沿用 Worker 自己下载 + 解析改库的老路径
  ADBLOCK_SYNC_MODE?: string;
  STATS_TOKEN?: string;
}

export interface RuleManifest {
  active: string;
  previous: string | null;
  sha256: string;
  size: number;
  updatedAt: string;
  // 可选：区域边界缓存。旧 manifest 没有该字段也能正常加载（回退全量扫描）。
  index?: {
    plainStart: number;
    plainEnd: number;
    fullStart: number;
    fullEnd: number;
    regexpStart: number;
  };
  // 可选：previous 版本的区域边界缓存，回退时同样免全量扫描。
  previousIndex?: {
    plainStart: number;
    plainEnd: number;
    fullStart: number;
    fullEnd: number;
    regexpStart: number;
  } | null;
}

// 只依赖 waitUntil，测试可直接传最小实现。
export interface WaitUntil {
  waitUntil(promise: Promise<unknown>): void;
}

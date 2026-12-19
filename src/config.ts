import { isGlobalUnicast, parseIp, subnetForEcs, type EcsSubnet } from "./ip";
import { DEFAULT_ADBLOCK_LIST_URL } from "./adlist";
import type { Env } from "./types";

const DEFAULT_DOMESTIC = "https://dns.alidns.com/dns-query";
const DEFAULT_DOMESTIC_FALLBACK = "https://doh.pub/dns-query";
const DEFAULT_GLOBAL = "https://dns.google/dns-query";
const DEFAULT_GLOBAL_FALLBACK = "https://cloudflare-dns.com/dns-query";
const DEFAULT_PATH = "/doh";

export type AdblockResponseMode = "nxdomain" | "zeroip" | "empty";

export interface WorkerConfig {
  path: string;
  domesticUrls: readonly [string, string];
  domesticEcsFallback: EcsSubnet | null;
  globalUrls: readonly [string, string];
  echGlobalHttps: boolean;
  forceDomesticDomains: readonly string[];
  adblockEnabled: boolean;
  adblockListUrl: string;
  adblockResponse: AdblockResponseMode;
}


function validatePath(value: string | undefined): string {
  const path = value ?? DEFAULT_PATH;
  if (
    !path.startsWith("/") ||
    path.startsWith("//") ||
    path.includes("?") ||
    path.includes("#") ||
    path.includes("\\") ||
    path.length > 256
  ) {
    throw new Error("invalid_doh_path");
  }
  return path;
}

function validateUpstream(value: string | undefined, fallback: string): string {
  let url: URL;
  try {
    url = new URL(value ?? fallback);
  } catch {
    throw new Error("invalid_upstream_url");
  }
  if (
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.hash !== "" ||
    url.search !== ""
  ) {
    throw new Error("invalid_upstream_url");
  }

  let hostname = url.hostname;
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    hostname = hostname.slice(1, -1);
  }
  const literal = parseIp(hostname);
  if (literal !== null && !isGlobalUnicast(literal)) {
    throw new Error("private_upstream_literal");
  }
  return url.toString();
}

// 国内兜底 ECS：只接受单个公网 IP，按与查询路径一致的掩码（IPv4 /24、IPv6 /48）归一化。
function validateDomesticEcsFallback(value: string | undefined): EcsSubnet | null {
  const trimmed = value?.trim() ?? "";
  if (trimmed === "") return null;
  const ip = parseIp(trimmed);
  if (ip === null || !isGlobalUnicast(ip)) {
    throw new Error("invalid_domestic_ecs_fallback");
  }
  const subnet = subnetForEcs(ip, 24, 48);
  if (subnet === null) throw new Error("invalid_domestic_ecs_fallback");
  return subnet;
}

// SVCB/HTTPS 是否强制走 global 上游（缺省开启）；关闭后回退原有国内分流。
function validateEchGlobalHttps(value: string | undefined): boolean {
  if (value === undefined) return true;
  const normalized = value.trim().toLowerCase();
  if (normalized === "" || normalized === "true" || normalized === "1" || normalized === "on") {
    return true;
  }
  if (normalized === "false" || normalized === "0" || normalized === "off") {
    return false;
  }
  throw new Error("invalid_ech_global_https");
}

function validateAdblockEnabled(value: string | undefined): boolean {
  if (value === undefined) return true;
  const normalized = value.trim().toLowerCase();
  if (normalized === "" || normalized === "true" || normalized === "1" || normalized === "on") {
    return true;
  }
  if (normalized === "false" || normalized === "0" || normalized === "off") {
    return false;
  }
  throw new Error("invalid_adblock_enabled");
}

function parseForceDomesticDomains(value: string | undefined): string[] {
  if (value === undefined || value.trim() === "") return [];
  const unique = new Set<string>();
  for (const part of value.split(/[\s,;]+/)) {
    const normalized = part.trim().toLowerCase().replace(/\.$/, "");
    if (normalized.length > 0 && normalized.includes(".")) {
      unique.add(normalized);
    }
  }
  return [...unique];
}

function validateAdblockResponse(value: string | undefined): AdblockResponseMode {
  const normalized = (value ?? "nxdomain").trim().toLowerCase();
  if (normalized === "nxdomain" || normalized === "zeroip" || normalized === "empty") {
    return normalized;
  }
  throw new Error("invalid_adblock_response");
}

export function readConfig(env: Env): WorkerConfig {
  return {
    path: validatePath(env.DOH_PATH),
    domesticUrls: [
      validateUpstream(env.DOMESTIC_DOH_URL, DEFAULT_DOMESTIC),
      validateUpstream(env.DOMESTIC_FALLBACK_DOH_URL, DEFAULT_DOMESTIC_FALLBACK)
    ],
    domesticEcsFallback: validateDomesticEcsFallback(env.DOMESTIC_ECS_FALLBACK),
    globalUrls: [
      validateUpstream(env.GLOBAL_DOH_URL, DEFAULT_GLOBAL),
      validateUpstream(env.GLOBAL_FALLBACK_DOH_URL, DEFAULT_GLOBAL_FALLBACK)
    ],
    echGlobalHttps: validateEchGlobalHttps(env.ECH_GLOBAL_HTTPS),
    forceDomesticDomains: parseForceDomesticDomains(env.FORCE_DOMESTIC_DOMAINS),
    adblockEnabled: validateAdblockEnabled(env.ADBLOCK_ENABLED),
    adblockListUrl: validateUpstream(env.ADBLOCK_LIST_URL, DEFAULT_ADBLOCK_LIST_URL),
    adblockResponse: validateAdblockResponse(env.ADBLOCK_RESPONSE)
  };
}

import { readConfig } from "../src/config";
import { MemoryKv } from "./helpers";

describe("worker configuration", () => {
  const base = () => ({ RULES_KV: new MemoryKv().asBinding() });

  it("uses safe defaults and accepts valid overrides", () => {
    expect(readConfig(base())).toMatchObject({
      path: "/doh",
      domesticUrls: [
        "https://dns.alidns.com/dns-query",
        "https://doh.pub/dns-query"
      ],
      globalUrls: [
        "https://dns.google/dns-query",
        "https://cloudflare-dns.com/dns-query"
      ],
      echGlobalHttps: true
    });
    expect(
      readConfig({
        ...base(),
        DOH_PATH: "/private-doh",
        GLOBAL_DOH_URL: "https://resolver.example/dns-query",
        GLOBAL_FALLBACK_DOH_URL: "https://backup.example/dns-query"
      })
    ).toMatchObject({
      path: "/private-doh",
      globalUrls: [
        "https://resolver.example/dns-query",
        "https://backup.example/dns-query"
      ]
    });
  });

  it.each([
    { DOH_PATH: "dns-query" },
    { DOH_PATH: "//evil" },
    { GLOBAL_DOH_URL: "http://8.8.8.8/dns-query" },
    { GLOBAL_DOH_URL: "https://user:pass@example.com/dns-query" },
    { GLOBAL_DOH_URL: "https://127.0.0.1/dns-query" },
    { GLOBAL_DOH_URL: "https://[::1]/dns-query" },
    { GLOBAL_DOH_URL: "https://example.com/dns-query?target=x" },
    { DOMESTIC_FALLBACK_DOH_URL: "https://127.0.0.1/dns-query" },
    { ECH_GLOBAL_HTTPS: "maybe" },
    { ADBLOCK_ENABLED: "maybe" },
    { ADBLOCK_RESPONSE: "drop-packets" },
    { ADBLOCK_LIST_URL: "http://anti-ad.net/domains.txt" }
  ])("rejects unsafe config %#", (override) => {
    expect(() => readConfig({ ...base(), ...override })).toThrow();
  });

  it("defaults domestic ECS fallback to null and parses public IPv4/IPv6 subnets", () => {
    expect(readConfig(base()).domesticEcsFallback).toBeNull();

    const ipv4 = readConfig({ ...base(), DOMESTIC_ECS_FALLBACK: " 1.2.3.99 " })
      .domesticEcsFallback;
    expect(ipv4).toMatchObject({
      family: 1,
      prefixLength: 24,
      network: Uint8Array.of(1, 2, 3, 0)
    });

    const ipv6 = readConfig({
      ...base(),
      DOMESTIC_ECS_FALLBACK: "2001:4860:1234:5678::1"
    }).domesticEcsFallback;
    expect(ipv6?.family).toBe(2);
    expect(ipv6?.prefixLength).toBe(48);
    expect(ipv6?.network.slice(0, 6)).toEqual(
      Uint8Array.of(0x20, 0x01, 0x48, 0x60, 0x12, 0x34)
    );
  });

  it.each([
    "not-an-ip",
    "1.2.3.4/24",
    "10.0.0.1",
    "192.168.1.1",
    "198.51.100.1",
    "fc00::1",
    "2001:db8::1"
  ])("rejects invalid domestic ECS fallback %s", (value) => {
    expect(() => readConfig({ ...base(), DOMESTIC_ECS_FALLBACK: value })).toThrow(
      "invalid_domestic_ecs_fallback"
    );
  });

  it.each([
    ["true", true],
    ["1", true],
    ["ON", true],
    ["false", false],
    ["0", false],
    ["off", false]
  ])("parses ECH_GLOBAL_HTTPS=%s as %s", (value, expected) => {
    expect(readConfig({ ...base(), ECH_GLOBAL_HTTPS: value }).echGlobalHttps).toBe(expected);
  });

  it("parses ad blocking options", () => {
    expect(readConfig(base())).toMatchObject({
      adblockEnabled: true,
      adblockListUrl: "https://anti-ad.net/domains.txt",
      adblockResponse: "nxdomain"
    });
    expect(
      readConfig({
        ...base(),
        ADBLOCK_ENABLED: "false",
        ADBLOCK_RESPONSE: "ZEROIP",
        ADBLOCK_LIST_URL: "https://mirror.example/list.txt"
      })
    ).toMatchObject({
      adblockEnabled: false,
      adblockResponse: "zeroip",
      adblockListUrl: "https://mirror.example/list.txt"
    });
  });
});

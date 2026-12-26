import { concatBytes, readU16, toArrayBuffer, writeU16, writeU32 } from "../src/binary";
import { parseDnsMessage } from "../src/dns";
import { handleRequest, resetAdListCacheForTest, resetDnsCacheForTest, resetStatsForTest, runScheduledTasks } from "../src/index";
import { flushStats } from "../src/stats";
import { updateAdList } from "../src/adlist";
import { resetRuleCacheForTest } from "../src/rules";
import { encodeName, envWithRules, makeQuery, makeResponseFromQuery, MemoryKv } from "./helpers";

function base64Url(data: Uint8Array): string {
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

interface CraftRecord {
  type: number;
  ttl?: number;
  rdata: Uint8Array;
}

// 构造带 answer 区的上游应答（A/CNAME 等），用于 CNAME 链与 TTL 测试
function craftUpstreamResponse(query: Uint8Array, records: CraftRecord[]): Uint8Array {
  const parsed = parseDnsMessage(query);
  const header = query.slice(0, 12);
  header[2] = (header[2] ?? 0) | 0x80;
  header[3] = (header[3] ?? 0) | 0x80;
  writeU16(header, 6, records.length);
  writeU16(header, 8, 0);
  writeU16(header, 10, 0);
  const parts: Uint8Array[] = [header, query.slice(12, parsed.question.endOffset)];
  for (const record of records) {
    const answer = new Uint8Array(12 + record.rdata.length);
    writeU16(answer, 0, 0xc00c);
    writeU16(answer, 2, record.type);
    writeU16(answer, 4, 1);
    writeU32(answer, 6, record.ttl ?? 60);
    writeU16(answer, 10, record.rdata.length);
    answer.set(record.rdata, 12);
    parts.push(answer);
  }
  return concatBytes(parts);
}

// Node 的 Request 没有 Cloudflare 的 cf 元数据；按需注入国家码以模拟边缘视角。
function requestWithCountry(request: Request, country?: string): Request {
  if (country !== undefined) {
    Object.defineProperty(request, "cf", { value: { country }, configurable: true });
  }
  return request;
}

function ecsOptionDataOf(message: Uint8Array): number[] | null {
  const opt = parseDnsMessage(message).opt;
  if (opt === null) return null;
  let offset = opt.rdataStart;
  while (offset < opt.rdataEnd) {
    const code = readU16(message, offset);
    const length = readU16(message, offset + 2);
    if (offset + 4 + length > opt.rdataEnd) return null;
    if (code === 8) return Array.from(message.slice(offset + 4, offset + 4 + length));
    offset += 4 + length;
  }
  return null;
}

function captureForwarded(): Uint8Array[] {
  const forwarded: Uint8Array[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const body = new Uint8Array(init?.body as ArrayBuffer);
      forwarded.push(body);
      return new Response(toArrayBuffer(makeResponseFromQuery(body)), {
        headers: { "content-type": "application/dns-message" }
      });
    })
  );
  return forwarded;
}

function postDnsQuery(
  env: Parameters<typeof handleRequest>[1],
  name: string,
  type: number,
  headers: Record<string, string>,
  country?: string,
  query = makeQuery(name, type)
): Promise<Response> {
  return handleRequest(
    requestWithCountry(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message", ...headers },
        body: toArrayBuffer(query)
      }),
      country
    ),
    env
  );
}

describe("DoH worker", () => {
  beforeEach(() => {
    resetRuleCacheForTest();
    resetAdListCacheForTest();
    resetDnsCacheForTest();
    resetStatsForTest();
    vi.restoreAllMocks();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  it("routes domestic POST to AliDNS and injects ECS", async () => {
    const { env } = await envWithRules();
    let destination = "";
    let forwarded = new Uint8Array();
    let redirect: RequestRedirect | undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        destination = String(input);
        forwarded = new Uint8Array(init?.body as ArrayBuffer);
        redirect = init?.redirect;
        return new Response(toArrayBuffer(makeResponseFromQuery(forwarded)), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const query = makeQuery("www.qq.com", 1);
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: {
          "content-type": "application/dns-message",
          "x-forwarded-for": "198.51.100.1, 8.8.4.123"
        },
        body: toArrayBuffer(query)
      }),
      env
    );
    expect(response.status).toBe(200);
    expect(destination).toBe("https://dns.alidns.com/dns-query");
    expect(redirect).toBe("manual");
    expect(parseDnsMessage(forwarded).opt).not.toBeNull();
    // 无 answer 记录时按默认 TTL 缓存
    expect(response.headers.get("cache-control")).toBe("private, max-age=60");
  });

  it("routes foreign GET to Google and supports base64url", async () => {
    const { env } = await envWithRules();
    const destinations: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        destinations.push(String(input));
        const body = new Uint8Array(init?.body as ArrayBuffer);
        return new Response(toArrayBuffer(makeResponseFromQuery(body)), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const query = makeQuery("example.net", 65);
    const response = await handleRequest(
      new Request(`https://worker.example/doh?dns=${base64Url(query)}`, {
        headers: { "x-forwarded-for": "2001:4860:4860::8888" }
      }),
      env
    );
    expect(response.status).toBe(200);
    expect(destinations).toEqual(["https://dns.google/dns-query"]);
  });

  it("prefers CF-Connecting-IP over spoofable X-Forwarded-For", async () => {
    const { env } = await envWithRules();
    let forwarded = new Uint8Array();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
        forwarded = new Uint8Array(init?.body as ArrayBuffer);
        return new Response(toArrayBuffer(makeResponseFromQuery(forwarded)), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const query = makeQuery("example.net", 66);
    const response = await handleRequest(
      new Request(`https://worker.example/doh?dns=${base64Url(query)}`, {
        headers: {
          "x-forwarded-for": "1.2.3.4, 192.168.1.1",
          "cf-connecting-ip": "8.8.4.123"
        }
      }),
      env
    );
    const opt = parseDnsMessage(forwarded).opt;
    const start = opt?.rdataStart ?? 0;
    expect(response.status).toBe(200);
    expect(Array.from(forwarded.slice(start, start + 11))).toEqual([
      0, 8, 0, 7, 0, 1, 24, 0, 8, 8, 4
    ]);
  });

  it("returns DNS SERVFAIL after exhausting the domestic group", async () => {
    const { env } = await envWithRules();
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request) => {
        calls.push(String(input));
        throw new TypeError("request to https://private.example/secret failed");
      })
    );
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("qq.com"))
      }),
      env
    );
    const body = new Uint8Array(await response.arrayBuffer());
    expect(readU16(body, 2) & 0x000f).toBe(2);
    expect(calls).toEqual([
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ]);
    expect(console.warn).toHaveBeenNthCalledWith(1, "doh_upstream_failed", {
      group: "domestic",
      role: "primary",
      reason: "network_error",
      detail: "TypeError: request to [url] failed"
    });
  });

  it("falls back from Google to Cloudflare without crossing groups", async () => {
    const { env } = await envWithRules();
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        calls.push(String(input));
        if (calls.length === 1) return new Response(null, { status: 503 });
        const body = new Uint8Array(init?.body as ArrayBuffer);
        return new Response(toArrayBuffer(makeResponseFromQuery(body)), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("example.net"))
      }),
      env
    );
    expect(calls).toEqual([
      "https://dns.google/dns-query",
      "https://cloudflare-dns.com/dns-query"
    ]);
    expect(console.warn).toHaveBeenCalledWith("doh_upstream_failed", {
      group: "global",
      role: "primary",
      reason: "http_status_503"
    });
    expect(readU16(new Uint8Array(await response.arrayBuffer()), 2) & 0xf).toBe(0);
  });

  it("falls back from AliDNS when it returns DNS SERVFAIL", async () => {
    const { env } = await envWithRules();
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        calls.push(String(input));
        const body = new Uint8Array(init?.body as ArrayBuffer);
        const dnsBody = makeResponseFromQuery(body);
        if (calls.length === 1) dnsBody[3] = ((dnsBody[3] ?? 0) & 0xf0) | 2;
        return new Response(toArrayBuffer(dnsBody), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("qq.com"))
      }),
      env
    );
    expect(calls).toEqual([
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ]);
    expect(console.warn).toHaveBeenCalledWith("doh_upstream_failed", {
      group: "domestic",
      role: "primary",
      reason: "dns_servfail"
    });
    expect(readU16(new Uint8Array(await response.arrayBuffer()), 2) & 0xf).toBe(0);
  });

  it("returns FORMERR for malformed DNS and empty HTTP errors for bad transport", async () => {
    const { env } = await envWithRules();
    const malformed = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(Uint8Array.of(1, 2, 3))
      }),
      env
    );
    expect(malformed.headers.get("content-type")).toBe("application/dns-message");
    expect(readU16(new Uint8Array(await malformed.arrayBuffer()), 2) & 0xf).toBe(1);

    const badGet = await handleRequest(
      new Request("https://worker.example/doh?dns=***"),
      env
    );
    expect(badGet.status).toBe(400);
    expect(await badGet.text()).toBe("");

    const wrongPath = await handleRequest(new Request("https://worker.example/"), env);
    // 非 DoH 路径返回空 404，不向扫描器暴露端点路径
    expect(wrongPath.status).toBe(404);
    expect(await wrongPath.text()).toBe("");

    const wrongType = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}"
      }),
      env
    );
    expect(wrongType.status).toBe(415);
  });

  it("rejects invalid upstream response identity", async () => {
    const { env } = await envWithRules();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
        const body = makeResponseFromQuery(new Uint8Array(init?.body as ArrayBuffer));
        body[0] = 0;
        body[1] = 1;
        return new Response(toArrayBuffer(body), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("example.net"))
      }),
      env
    );
    const body = new Uint8Array(await response.arrayBuffer());
    expect(readU16(body, 2) & 0xf).toBe(2);
  });

  it("returns SERVFAIL without leaking invalid environment configuration", async () => {
    const env = {
      RULES_KV: new MemoryKv().asBinding(),
      GLOBAL_DOH_URL: "http://127.0.0.1/dns-query"
    };
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("example.net"))
      }),
      env
    );
    expect(response.status).toBe(200);
    expect(readU16(new Uint8Array(await response.arrayBuffer()), 2) & 0xf).toBe(2);
  });
});

describe("ad blocking", () => {
  beforeEach(() => {
    resetRuleCacheForTest();
    resetAdListCacheForTest();
    resetDnsCacheForTest();
    resetStatsForTest();
    vi.restoreAllMocks();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  function stubUpstream() {
    return vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const body = new Uint8Array(init?.body as ArrayBuffer);
      return new Response(toArrayBuffer(makeResponseFromQuery(body)), {
        headers: { "content-type": "application/dns-message" }
      });
    });
  }

  it("answers NXDOMAIN with a negative-caching SOA for blocklisted domains", async () => {
    const { env } = await envWithRules();
    const fetchMock = stubUpstream();
    vi.stubGlobal("fetch", fetchMock);
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("ads.g.doubleclick.net", 1))
      }),
      env
    );
    expect(fetchMock).not.toHaveBeenCalled();
    const body = new Uint8Array(await response.arrayBuffer());
    expect(readU16(body, 2) & 0xf).toBe(3); // NXDOMAIN
    expect(parseDnsMessage(body).question.name.ruleName).toBe("ads.g.doubleclick.net");
    // 负缓存：Authority 区必须带 1 条 SOA，否则部分 OS 解析器不会缓存拦截结论
    expect(parseDnsMessage(body).authorityCount).toBe(1);
    expect(response.headers.get("cache-control")).toBe("private, max-age=300");
  });

  it("forwards queries for allowlisted domains even when blacklisted", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { ADBLOCK_ALLOWLIST: "doubleclick.net" }
    });
    const fetchMock = stubUpstream();
    vi.stubGlobal("fetch", fetchMock);
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("doubleclick.net", 1))
      }),
      env
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(readU16(new Uint8Array(await response.arrayBuffer()), 2) & 0xf).toBe(0);
  });

  it("stops blocking entirely when ADBLOCK_ENABLED=false", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { ADBLOCK_ENABLED: "false" }
    });
    const fetchMock = stubUpstream();
    vi.stubGlobal("fetch", fetchMock);
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("doubleclick.net", 1))
      }),
      env
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(readU16(new Uint8Array(await response.arrayBuffer()), 2) & 0xf).toBe(0);
  });

  it("answers 0.0.0.0/:: in zeroip mode and NOERROR-empty for other types", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { ADBLOCK_RESPONSE: "zeroip" }
    });
    const aResponse = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("doubleclick.net", 1))
      }),
      env
    );
    const aBody = new Uint8Array(await aResponse.arrayBuffer());
    expect(readU16(aBody, 2) & 0x0400).toBe(0x0400); // AA
    expect(readU16(aBody, 6)).toBe(1);
    expect(Array.from(aBody.slice(aBody.length - 4))).toEqual([0, 0, 0, 0]);

    const aaaaResponse = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("doubleclick.net", 28))
      }),
      env
    );
    const aaaaBody = new Uint8Array(await aaaaResponse.arrayBuffer());
    expect(readU16(aaaaBody, 6)).toBe(1);
    expect(Array.from(aaaaBody.slice(aaaaBody.length - 16))).toEqual(new Array<number>(16).fill(0));

    const txtResponse = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("doubleclick.net", 16))
      }),
      env
    );
    const txtBody = new Uint8Array(await txtResponse.arrayBuffer());
    expect(readU16(txtBody, 2) & 0xf).toBe(0);
    expect(readU16(txtBody, 6)).toBe(0);
  });

  it("answers NOERROR-empty in empty mode", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { ADBLOCK_RESPONSE: "empty" }
    });
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("doubleclick.net", 1))
      }),
      env
    );
    const body = new Uint8Array(await response.arrayBuffer());
    expect(readU16(body, 2) & 0xf).toBe(0);
    expect(readU16(body, 6)).toBe(0);
  });

  it("blocks CNAME-cloaked targets", async () => {
    const { env } = await envWithRules();
    // answer: CNAME → doubleclick.net（黑名单命中）
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        const query = makeQuery("media.brand.example", 1);
        const response = craftUpstreamResponse(query, [
          { type: 5, rdata: encodeName("doubleclick.net") }
        ]);
        return new Response(toArrayBuffer(response), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const blocked = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("media.brand.example", 1))
      }),
      env
    );
    expect(readU16(new Uint8Array(await blocked.arrayBuffer()), 2) & 0xf).toBe(3);
  });

  it("blocks HTTPS (type 65) alias-mode targets and caches the verdict", async () => {
    const { env } = await envWithRules();
    const fetchMock = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
      const query = new Uint8Array(init?.body as ArrayBuffer);
      // HTTPS AliasMode：SvcPriority(2) + TargetName
      const rdata = concatBytes([Uint8Array.of(0, 0), encodeName("doubleclick.net")]);
      const response = craftUpstreamResponse(query, [{ type: 65, rdata }]);
      return new Response(toArrayBuffer(response), {
        headers: { "content-type": "application/dns-message" }
      });
    });
    vi.stubGlobal("fetch", fetchMock);
    const buildRequest = (): Request =>
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("media.brand.example", 65))
      });

    const first = await handleRequest(buildRequest(), env);
    const firstBody = new Uint8Array(await first.arrayBuffer());
    expect(readU16(firstBody, 2) & 0xf).toBe(3); // NXDOMAIN
    expect(first.headers.get("cache-control")).toBe("private, max-age=300");

    // 同一个伪装域名再次查询：命中拦截缓存，不再付上游 RTT
    const second = await handleRequest(buildRequest(), env);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(readU16(new Uint8Array(await second.arrayBuffer()), 2) & 0xf).toBe(3);
  });

  it("invalidates cached answers when the adlist version changes", async () => {
    const { env } = await envWithRules();
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
        calls += 1;
        const query = new Uint8Array(init?.body as ArrayBuffer);
        return new Response(
          toArrayBuffer(craftUpstreamResponse(query, [
            { type: 1, ttl: 600, rdata: Uint8Array.of(7, 7, 7, calls) }
          ])),
          { headers: { "content-type": "application/dns-message" } }
        );
      })
    );
    const buildRequest = (): Request =>
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("version-check.example.net", 1))
      });

    await handleRequest(buildRequest(), env);
    await handleRequest(buildRequest(), env);
    expect(calls).toBe(1); // 第二次命中缓存

    // 换一版拦截表：旧缓存绑定的 adVersion 已过期，必须回源
    await updateAdList(
      env,
      vi.fn(async () => new Response("new-blocked.example", {
        headers: { "content-type": "text/plain" }
      })) as unknown as typeof fetch
    );
    await handleRequest(buildRequest(), env);
    expect(calls).toBe(2);
  });


  it("honors allowlisted CNAME chains", async () => {
    // answer: CNAME → hm.baidu.com（白名单豁免）
    const { env } = await envWithRules(undefined, {
      overrides: { ADBLOCK_ALLOWLIST: "hm.baidu.com" }
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        const query = makeQuery("media.brand.example", 1);
        const response = craftUpstreamResponse(query, [
          { type: 5, rdata: encodeName("hm.baidu.com") }
        ]);
        return new Response(toArrayBuffer(response), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const allowed = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("media.brand.example", 1))
      }),
      env
    );
    expect(readU16(new Uint8Array(await allowed.arrayBuffer()), 2) & 0xf).toBe(0);
  });

  it("does not conflate long domains sharing a truncated prefix", async () => {
    const { env } = await envWithRules();
    // 两个域名前 20+ 字节完全一致（旧 30 字节截断键会碰撞）
    const first = makeQuery("aaaaaaaaaaaaaaaaaaaaaa1.example.net", 1);
    const second = makeQuery("aaaaaaaaaaaaaaaaaaaaaa2.example.net", 1);
    const responses = new Map<string, Uint8Array>();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
        const query = new Uint8Array(init?.body as ArrayBuffer);
        const parsed = parseDnsMessage(query);
        const name = parsed.question.name.ruleName ?? "";
        const digit = Number(/a+(\d)\.example/.exec(name)?.[1] ?? 0);
        const response = craftUpstreamResponse(query, [
          { type: 1, rdata: Uint8Array.of(10, 0, 0, digit) }
        ]);
        responses.set(name, response);
        return new Response(toArrayBuffer(response), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const firstResponse = new Uint8Array(
      await (
        await handleRequest(
          new Request("https://worker.example/doh", {
            method: "POST",
            headers: { "content-type": "application/dns-message" },
            body: toArrayBuffer(first)
          }),
          env
        )
      ).arrayBuffer()
    );
    const secondResponse = new Uint8Array(
      await (
        await handleRequest(
          new Request("https://worker.example/doh", {
            method: "POST",
            headers: { "content-type": "application/dns-message" },
            body: toArrayBuffer(second)
          }),
          env
        )
      ).arrayBuffer()
    );
    // 第二个查询不得命中第一个的缓存（旧实现会返回 10.0.0.1）
    expect(secondResponse.slice(-4)).toEqual(Uint8Array.of(10, 0, 0, 2));
    expect(firstResponse.slice(-4)).toEqual(Uint8Array.of(10, 0, 0, 1));
    expect(responses.size).toBe(2);
  });

  it("clamps cache TTL to the upstream answer TTL", async () => {
    const { env } = await envWithRules();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
        const query = new Uint8Array(init?.body as ArrayBuffer);
        const response = craftUpstreamResponse(query, [
          { type: 1, ttl: 100000, rdata: Uint8Array.of(1, 2, 3, 4) }
        ]);
        return new Response(toArrayBuffer(response), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const response = await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("cache-ttl-up.example.net", 1))
      }),
      env
    );
    expect(response.headers.get("cache-control")).toBe("private, max-age=1800");
  });

  it("exposes aggregated stats behind the token gate", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { STATS_TOKEN: "secret" }
    });
    await handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("doubleclick.net", 1))
      }),
      env
    );
    await flushStats(env); // 测试环境没有 ctx，显式落盘
    const noToken = await handleRequest(
      new Request("https://worker.example/stats"),
      env
    );
    expect(noToken.status).toBe(404);

    const stats = await handleRequest(
      new Request("https://worker.example/stats", { headers: { "x-stats-token": "secret" } }),
      env
    );
    expect(stats.status).toBe(200);
    const body = (await stats.json()) as { total: number; blocked: number };
    expect(body.total).toBeGreaterThanOrEqual(1);
    expect(body.blocked).toBeGreaterThanOrEqual(1);
  });
});

describe("performance: SWR cache and hedged upstreams", () => {
  beforeEach(() => {
    resetRuleCacheForTest();
    resetAdListCacheForTest();
    resetDnsCacheForTest();
    resetStatsForTest();
    vi.restoreAllMocks();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function postQuery(env: Parameters<typeof handleRequest>[1], ctx?: unknown): Promise<Response> {
    return handleRequest(
      new Request("https://worker.example/doh", {
        method: "POST",
        headers: { "content-type": "application/dns-message" },
        body: toArrayBuffer(makeQuery("swr.example.net", 1))
      }),
      env,
      ctx as never
    );
  }

  it("serves stale answers immediately and refreshes in the background", async () => {
    vi.useFakeTimers();
    try {
      const { env } = await envWithRules();
      let call = 0;
      vi.stubGlobal(
        "fetch",
        vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
          call += 1;
          const query = new Uint8Array(init?.body as ArrayBuffer);
          const response = craftUpstreamResponse(query, [
            { type: 1, ttl: 60, rdata: Uint8Array.of(call, 0, 0, call) }
          ]);
          return new Response(toArrayBuffer(response), {
            headers: { "content-type": "application/dns-message" }
          });
        })
      );
      const ctxPromises: Promise<unknown>[] = [];
      const ctx = { waitUntil: (p: Promise<unknown>) => ctxPromises.push(p) };

      const first = await postQuery(env, ctx);
      expect(call).toBe(1);
      expect(new Uint8Array(await first.arrayBuffer()).slice(-4)).toEqual(
        Uint8Array.of(1, 0, 0, 1)
      );

      // 61 秒后条目过期，但仍在 30 分钟 stale 窗口内：立即返回旧值
      vi.setSystemTime(Date.now() + 61_000);
      const second = await postQuery(env, ctx);
      expect(call).toBe(1); // 未打上游
      expect(second.headers.get("cache-control")).toBe("no-store");
      expect(new Uint8Array(await second.arrayBuffer()).slice(-4)).toEqual(
        Uint8Array.of(1, 0, 0, 1)
      );

      // 后台刷新完成后，缓存里是新值
      await Promise.all(ctxPromises);
      expect(call).toBe(2);
      const third = await postQuery(env, ctx);
      expect(call).toBe(2);
      expect(new Uint8Array(await third.arrayBuffer()).slice(-4)).toEqual(
        Uint8Array.of(2, 0, 0, 2)
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("hedges to the fallback when the primary is slow", async () => {
    const { env } = await envWithRules();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        const query = new Uint8Array(init?.body as ArrayBuffer);
        if (String(input).includes("dns.google")) {
          await sleep(600); // 超过 250ms 对冲窗口
          return new Response(
            toArrayBuffer(craftUpstreamResponse(query, [
              { type: 1, ttl: 60, rdata: Uint8Array.of(1, 1, 1, 1) }
            ])),
            { headers: { "content-type": "application/dns-message" } }
          );
        }
        return new Response(
          toArrayBuffer(craftUpstreamResponse(query, [
            { type: 1, ttl: 60, rdata: Uint8Array.of(2, 2, 2, 2) }
          ])),
          { headers: { "content-type": "application/dns-message" } }
        );
      })
    );
    const startedAt = Date.now();
    const response = await postQuery(env);
    const elapsed = Date.now() - startedAt;
    expect(elapsed).toBeLessThan(500);
    expect(new Uint8Array(await response.arrayBuffer()).slice(-4)).toEqual(
      Uint8Array.of(2, 2, 2, 2)
    );
  });

  it("keeps the primary answer when it arrives within the hedge window", async () => {
    const { env } = await envWithRules();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        const query = new Uint8Array(init?.body as ArrayBuffer);
        if (String(input).includes("dns.google")) {
          return new Response(
            toArrayBuffer(craftUpstreamResponse(query, [
              { type: 1, ttl: 60, rdata: Uint8Array.of(1, 1, 1, 1) }
            ])),
            { headers: { "content-type": "application/dns-message" } }
          );
        }
        await sleep(600);
        return new Response(
          toArrayBuffer(craftUpstreamResponse(query, [
            { type: 1, ttl: 60, rdata: Uint8Array.of(2, 2, 2, 2) }
          ])),
          { headers: { "content-type": "application/dns-message" } }
        );
      })
    );
    const startedAt = Date.now();
    const response = await postQuery(env);
    const elapsed = Date.now() - startedAt;
    expect(elapsed).toBeLessThan(500);
    expect(new Uint8Array(await response.arrayBuffer()).slice(-4)).toEqual(
      Uint8Array.of(1, 1, 1, 1)
    );
  });

  it("tracks upstream latency and cache hit rate in stats", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { STATS_TOKEN: "secret" }
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
        const query = new Uint8Array(init?.body as ArrayBuffer);
        return new Response(
          toArrayBuffer(craftUpstreamResponse(query, [
            { type: 1, ttl: 120, rdata: Uint8Array.of(9, 9, 9, 9) }
          ])),
          { headers: { "content-type": "application/dns-message" } }
        );
      })
    );
    await postQuery(env);
    await postQuery(env); // 命中缓存
    await flushStats(env);

    const stats = await handleRequest(
      new Request("https://worker.example/stats", { headers: { "x-stats-token": "secret" } }),
      env
    );
    const body = (await stats.json()) as {
      total: number;
      cacheHits: number;
      cacheHitRate: number;
      upstreamCount: number;
      upstreamAvgMs: number;
    };
    expect(body.total).toBe(2);
    expect(body.cacheHits).toBe(1);
    expect(body.cacheHitRate).toBe(50);
    expect(body.upstreamCount).toBe(1);
    expect(body.upstreamAvgMs).toBeGreaterThanOrEqual(0);
  });
});

describe("ECS subnet selection", () => {
  beforeEach(() => {
    resetRuleCacheForTest();
    resetAdListCacheForTest();
    resetDnsCacheForTest();
    resetStatsForTest();
    vi.restoreAllMocks();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  it("uses the domestic fallback behind an overseas proxy without polluting other subnets", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { DOMESTIC_ECS_FALLBACK: "1.2.3.99" }
    });
    const forwarded = captureForwarded();

    await postDnsQuery(env, "www.qq.com", 1, { "x-forwarded-for": "8.8.4.123" }, "US");
    expect(ecsOptionDataOf(forwarded[0] ?? new Uint8Array())).toEqual([
      0, 1, 24, 0, 1, 2, 3
    ]);

    await postDnsQuery(env, "www.qq.com", 1, { "x-forwarded-for": "8.8.4.123" }, "CN");
    expect(forwarded).toHaveLength(2); // 两种视角必须分键缓存
    expect(ecsOptionDataOf(forwarded[1] ?? new Uint8Array())).toEqual([
      0, 1, 24, 0, 8, 8, 4
    ]);

    await postDnsQuery(
      env,
      "www.qq.com",
      28,
      { "x-forwarded-for": "2001:4860:1234:5678::1" },
      "CN"
    );
    expect(ecsOptionDataOf(forwarded[2] ?? new Uint8Array())).toEqual([
      0, 2, 48, 0, 0x20, 0x01, 0x48, 0x60, 0x12, 0x34
    ]);
  });

  it("strips mainland ECS from global domains on direct CN requests", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { DOMESTIC_ECS_FALLBACK: "1.2.3.99" }
    });
    const forwarded = captureForwarded();
    const oldEcs = new Uint8Array(11);
    writeU16(oldEcs, 0, 8);
    writeU16(oldEcs, 2, 7);
    oldEcs[5] = 1;
    oldEcs[6] = 24;
    oldEcs.set([9, 9, 9, 9], 7);

    await postDnsQuery(
      env,
      "example.net",
      1,
      { "x-forwarded-for": "8.8.4.123" },
      "CN",
      makeQuery("example.net", 1, { optOptions: oldEcs })
    );
    expect(ecsOptionDataOf(forwarded[0] ?? new Uint8Array())).toBeNull();

    await postDnsQuery(env, "example.net", 1, { "x-forwarded-for": "8.8.4.123" }, "US");
    expect(forwarded).toHaveLength(2);
    expect(ecsOptionDataOf(forwarded[1] ?? new Uint8Array())).toEqual([
      0, 1, 24, 0, 8, 8, 4
    ]);
  });

  it("keeps the original client ECS when cf metadata and fallback are absent", async () => {
    const { env } = await envWithRules();
    const forwarded = captureForwarded();

    await postDnsQuery(env, "www.qq.com", 1, { "x-forwarded-for": "8.8.4.123" });
    expect(ecsOptionDataOf(forwarded[0] ?? new Uint8Array())).toEqual([
      0, 1, 24, 0, 8, 8, 4
    ]);

    await postDnsQuery(
      env,
      "example.net",
      1,
      { "x-forwarded-for": "2001:4860:1234:5678::1" }
    );
    expect(ecsOptionDataOf(forwarded[1] ?? new Uint8Array())).toEqual([
      0, 2, 48, 0, 0x20, 0x01, 0x48, 0x60, 0x12, 0x34
    ]);
  });
});

describe("ECH routing, singleflight and error boundary", () => {
  beforeEach(() => {
    resetRuleCacheForTest();
    resetAdListCacheForTest();
    resetDnsCacheForTest();
    resetStatsForTest();
    vi.restoreAllMocks();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  function captureDestinations(): string[] {
    const destinations: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        destinations.push(String(input));
        const body = new Uint8Array(init?.body as ArrayBuffer);
        return new Response(toArrayBuffer(makeResponseFromQuery(body)), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    return destinations;
  }

  it("routes SVCB/HTTPS to global by default and falls back when disabled", async () => {
    const { env } = await envWithRules();
    const destinations = captureDestinations();

    await postDnsQuery(env, "www.qq.com", 65, {});
    await postDnsQuery(env, "www.qq.com", 64, {});
    await postDnsQuery(env, "www.qq.com", 1, {});
    expect(destinations).toEqual([
      "https://dns.google/dns-query",
      "https://dns.google/dns-query",
      "https://dns.alidns.com/dns-query"
    ]);

    const disabled = await envWithRules(undefined, {
      overrides: { ECH_GLOBAL_HTTPS: "false" }
    });
    resetDnsCacheForTest(); // 避免复用上一段 global 应答的缓存键
    destinations.length = 0;
    await postDnsQuery(disabled.env, "www.qq.com", 65, {});
    expect(destinations).toEqual(["https://dns.alidns.com/dns-query"]);
  });

  it("keeps adblock ahead of ECH routing", async () => {
    const { env } = await envWithRules();
    const destinations = captureDestinations();
    const response = await postDnsQuery(env, "doubleclick.net", 65, {});
    expect(destinations).toEqual([]);
    expect(readU16(new Uint8Array(await response.arrayBuffer()), 2) & 0xf).toBe(3);
  });

  it("singleflights concurrent queries and restores each transaction id", async () => {
    const { env } = await envWithRules();
    let calls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
        calls += 1;
        await new Promise((done) => setTimeout(done, 80));
        const body = new Uint8Array(init?.body as ArrayBuffer);
        return new Response(toArrayBuffer(makeResponseFromQuery(body)), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    const ids = [0x1111, 0x2222, 0x3333];
    const responses = await Promise.all(
      ids.map((id) =>
        postDnsQuery(
          env,
          "www.qq.com",
          1,
          {},
          undefined,
          makeQuery("www.qq.com", 1, { id })
        )
      )
    );
    expect(calls).toBe(1);
    for (let i = 0; i < ids.length; i += 1) {
      const body = new Uint8Array(await (responses[i] as Response).arrayBuffer());
      expect(readU16(body, 0)).toBe(ids[i]);
    }
  });

  it("returns 500 instead of rejecting on unexpected request errors", async () => {
    const env = {
      RULES_KV: new MemoryKv().asBinding(),
      get DOH_PATH(): string {
        throw new Error("boom");
      }
    } as unknown as Parameters<typeof handleRequest>[1];
    const response = await handleRequest(new Request("https://worker.example/doh"), env);
    expect(response.status).toBe(500);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(console.warn).toHaveBeenCalledWith("doh_unhandled_error");
  });
});

describe("cron scheduling", () => {
  beforeEach(() => {
    resetRuleCacheForTest();
    resetAdListCacheForTest();
    resetDnsCacheForTest();
    resetStatsForTest();
    vi.restoreAllMocks();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  function stubOfflineFetch(): string[] {
    const urls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request) => {
        urls.push(String(input));
        throw new TypeError("offline");
      })
    );
    return urls;
  }

  it("does not refresh the adlist during cron in external sync mode", async () => {
    const { env } = await envWithRules(undefined, {
      adlist: null,
      overrides: { ADBLOCK_SYNC_MODE: "external" }
    });
    const urls = stubOfflineFetch();

    await runScheduledTasks(env);
    expect(urls.some((url) => url.includes("anti-ad.net") || url.includes("adlist"))).toBe(false);
  });

  it("still refreshes the adlist during cron in worker mode", async () => {
    const { env } = await envWithRules(undefined, { adlist: null });
    const urls = stubOfflineFetch();

    await runScheduledTasks(env);
    expect(urls).toContain("https://anti-ad.net/domains.txt");
  });
});

describe("security hardening", () => {
  beforeEach(() => {
    resetRuleCacheForTest();
    resetAdListCacheForTest();
    resetDnsCacheForTest();
    resetStatsForTest();
    vi.restoreAllMocks();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  it("refuses ANY (255) and AXFR (252) queries without forwarding upstream", async () => {
    const { env } = await envWithRules();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    for (const qtype of [255, 252, 251]) {
      const response = await handleRequest(
        new Request("https://worker.example/doh", {
          method: "POST",
          headers: { "content-type": "application/dns-message" },
          body: toArrayBuffer(makeQuery("example.net", qtype))
        }),
        env
      );
      expect(response.status).toBe(200);
      const body = new Uint8Array(await response.arrayBuffer());
      expect(readU16(body, 2) & 0x000f).toBe(5); // REFUSED
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("respects configurable FORCE_DOMESTIC_DOMAINS without hardcoding GitHub", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { FORCE_DOMESTIC_DOMAINS: "custom-cn.example" }
    });
    const destinations: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        destinations.push(String(input));
        const body = new Uint8Array(init?.body as ArrayBuffer);
        return new Response(toArrayBuffer(makeResponseFromQuery(body)), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );
    await postDnsQuery(env, "github.com", 1, {});
    await postDnsQuery(env, "api.custom-cn.example", 1, {});
    expect(destinations).toEqual([
      "https://dns.google/dns-query",
      "https://dns.alidns.com/dns-query"
    ]);
  });
});

describe("cold-start parallelism & L2 edge cache", () => {
  class MemoryEdgeCache {
    readonly store = new Map<string, Response>();
    async match(request: Request | string): Promise<Response | undefined> {
      const key = typeof request === "string" ? request : request.url;
      const found = this.store.get(key);
      return found === undefined ? undefined : found.clone();
    }
    async put(request: Request | string, response: Response): Promise<void> {
      const key = typeof request === "string" ? request : request.url;
      this.store.set(key, response.clone());
    }
  }

  beforeEach(() => {
    resetRuleCacheForTest();
    resetAdListCacheForTest();
    resetDnsCacheForTest();
    resetStatsForTest();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("serves from L2 caches.default after isolate L1 reset with rewritten transaction ID", async () => {
    const { env } = await envWithRules();
    const edgeCache = new MemoryEdgeCache();
    vi.stubGlobal("caches", { default: edgeCache });

    let upstreamCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
        upstreamCalls += 1;
        const body = new Uint8Array(init?.body as ArrayBuffer);
        const answer = craftUpstreamResponse(body, [
          { type: 1, ttl: 120, rdata: new Uint8Array([93, 184, 216, 34]) }
        ]);
        return new Response(toArrayBuffer(answer), {
          headers: { "content-type": "application/dns-message" }
        });
      })
    );

    const pending: Promise<unknown>[] = [];
    const ctx = { waitUntil: (promise: Promise<unknown>) => void pending.push(promise) };

    const q1 = makeQuery("edge-hit.example", 1, { id: 0x1111 });
    const res1 = await handleRequest(
      requestWithCountry(
        new Request("https://worker.example/doh", {
          method: "POST",
          headers: {
            "content-type": "application/dns-message",
            "cf-connecting-ip": "1.2.3.4"
          },
          body: toArrayBuffer(q1)
        }),
        "US"
      ),
      env,
      ctx
    );
    await Promise.all(pending);
    expect(res1.status).toBe(200);
    expect(upstreamCalls).toBe(1);
    expect(edgeCache.store.size).toBe(1);

    // 模拟 Isolate 重启：清空 L1 内存缓存
    resetDnsCacheForTest();

    const q2 = makeQuery("edge-hit.example", 1, { id: 0x2222 });
    const res2 = await handleRequest(
      requestWithCountry(
        new Request("https://worker.example/doh", {
          method: "POST",
          headers: {
            "content-type": "application/dns-message",
            "cf-connecting-ip": "1.2.3.99" // 同 /24 子网应命中 L2
          },
          body: toArrayBuffer(q2)
        }),
        "US"
      ),
      env,
      ctx
    );
    expect(res2.status).toBe(200);
    expect(upstreamCalls).toBe(1); // L2 命中，未打上游
    expect(res2.headers.get("cache-control")).toMatch(/^private, max-age=\d+$/);
    const body2 = new Uint8Array(await res2.arrayBuffer());
    expect(readU16(body2, 0)).toBe(0x2222);

    // 不同 /24 子网不得共享 L2 缓存
    resetDnsCacheForTest();
    const q3 = makeQuery("edge-hit.example", 1, { id: 0x3333 });
    const res3 = await handleRequest(
      requestWithCountry(
        new Request("https://worker.example/doh", {
          method: "POST",
          headers: {
            "content-type": "application/dns-message",
            "cf-connecting-ip": "5.6.7.8"
          },
          body: toArrayBuffer(q3)
        }),
        "US"
      ),
      env,
      ctx
    );
    expect(res3.status).toBe(200);
    expect(upstreamCalls).toBe(2);
  });

  it("loads adlist allowlist, adlist manifest, and domestic rules manifest concurrently on cold start", async () => {
    const { env } = await envWithRules();
    const originalGet = env.RULES_KV.get.bind(env.RULES_KV);
    const startedKeys: string[] = [];
    const gates: Array<() => void> = [];

    env.RULES_KV.get = (async (key: string, type?: unknown) => {
      startedKeys.push(key);
      if (key === "adlist:allowlist" || key === "adlist:active" || key === "rules:active") {
        await new Promise<void>((resolve) => {
          gates.push(resolve);
          if (gates.length === 3) {
            for (const release of gates) release();
          }
        });
      }
      return await originalGet(key, type as never);
    }) as typeof env.RULES_KV.get;

    captureForwarded();
    const res = await postDnsQuery(env, "parallel-cold.example", 1, {});
    expect(res.status).toBe(200);
    // 三个首轮 KV 读取必须并发发起，否则门闩永远不会凑齐 3 个而超时死锁
    expect(startedKeys.slice(0, 3).sort()).toEqual([
      "adlist:active",
      "adlist:allowlist",
      "rules:active"
    ]);
  });
});

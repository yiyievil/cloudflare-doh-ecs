import {
  buildFirstByteBuckets,
  classifyDomain,
  DEFAULT_ADBLOCK_LIST_URL,
  ensureAdLists,
  getAdLists,
  inspectAdData,
  normalizeDomainList,
  pruneRedundantSubdomains,
  resetAdListCacheForTest,
  updateAdList,
  ADLIST_ALLOWLIST_KEY,
  ADLIST_MANIFEST_KEY
} from "../src/adlist";
import { envWithRules, makeAdListBytes, seedAdList } from "./helpers";

function textFetcher(body: string): typeof fetch {
  return vi.fn(async () => {
    return new Response(body, { headers: { "content-type": "text/plain" } });
  }) as unknown as typeof fetch;
}

describe("adlist normalization", () => {
  it("strips comments, case, duplicates, BOM and CRLF, then sorts", () => {
    const text =
      "\uFEFF#TITLE=anti-AD\r\nDoubleClick.NET\r\nads.foo.com\r\n#comment\r\n" +
      "doubleclick.net\r\n!filter\r\nNot A Domain\r\nbar.cn\r\n\r\n";
    expect(normalizeDomainList(text)).toEqual(["ads.foo.com", "bar.cn", "doubleclick.net"]);
  });

  it("keeps single-label and underscore domains", () => {
    // 拒绝单标签 TLD（如 com / localhost），防止上游投毒在父子域剪枝时清空整类域名
    expect(normalizeDomainList("com\nlocalhost\n_dmarc.foo.com\nxn--fiq228c.com")).toEqual([
      "_dmarc.foo.com",
      "xn--fiq228c.com"
    ]);
  });

  it("parses plain, adblock, exception and hosts syntaxes", () => {
    const text = [
      "# plain comment",
      "! adblock comment",
      "plain.example",
      "||adblock.example^",
      "||important.example^$important",
      "||thirdparty.example^$third-party,script",
      "||exempt.example^",
      "@@||exempt.example^",
      "0.0.0.0 hosts-a.example hosts-b.example",
      "127.0.0.1 localhost",
      "*.wildcard.example",
      "0.0.0.0 # 只有注释，没有域名",
      "10.1.2.3 bare-ip.example"
    ].join("\n");
    expect(normalizeDomainList(text)).toEqual([
      "adblock.example",
      "bare-ip.example",
      "hosts-a.example",
      "hosts-b.example",
      "important.example",
      "plain.example",
      "thirdparty.example",
      "wildcard.example"
    ]);
  });

  it("prunes subdomains whose parent is already listed", () => {
    expect(
      pruneRedundantSubdomains([
        "ads.example.com",
        "example.com",
        "tracker.ad.example.com",
        "other.net",
        "deep.a.other.net"
      ])
    ).toEqual(["example.com", "other.net"]);
  });

  it("builds first-byte buckets that line up with the stored offsets", () => {
    const bytes = new TextEncoder().encode(
      "ads.example.com\ncnzz.com\ndoubleclick.net\nhm.baidu.com"
    );
    const buckets = buildFirstByteBuckets(bytes);
    expect(bytes.length).toBe(53);
    // '-'、数字、'_' 都没有条目：空桶
    expect([buckets[0x2d * 2], buckets[0x2d * 2 + 1]]).toEqual([0, 0]);
    expect([buckets[0x30 * 2], buckets[0x30 * 2 + 1]]).toEqual([0, 0]);
    // 'a' → ads.example.com（0..16）
    expect([buckets[97 * 2], buckets[97 * 2 + 1]]).toEqual([0, 16]);
    // 'c' → cnzz.com（16..25）
    expect([buckets[99 * 2], buckets[99 * 2 + 1]]).toEqual([16, 25]);
    // 'd' → doubleclick.net（25..41）
    expect([buckets[100 * 2], buckets[100 * 2 + 1]]).toEqual([25, 41]);
    // 'h' → hm.baidu.com（41..53）
    expect([buckets[104 * 2], buckets[104 * 2 + 1]]).toEqual([41, 53]);
    // 中间没有条目的字母是空桶，'z' 落到末尾
    expect([buckets[101 * 2], buckets[101 * 2 + 1]]).toEqual([41, 41]);
    expect([buckets[122 * 2], buckets[122 * 2 + 1]]).toEqual([53, 53]);
    // 非法首字节恒为空桶
    expect([buckets[65 * 2], buckets[65 * 2 + 1]]).toEqual([0, 0]);
  });

  it("validates stored form strictly", () => {
    const bytes = (text: string) => new TextEncoder().encode(text);
    expect(inspectAdData(bytes("a.cn\nb.cn"))).toBe(2);
    expect(() => inspectAdData(bytes("b.cn\na.cn"))).toThrow("adlist_not_strictly_sorted");
    expect(() => inspectAdData(bytes("a.cn\nB.cn"))).toThrow("adlist_invalid_char");
    expect(() => inspectAdData(bytes("a.cn\r\nb.cn"))).toThrow("adlist_invalid_char");
    expect(() => inspectAdData(bytes("a.cn\n\nb.cn"))).toThrow("adlist_empty_line");
    expect(() => inspectAdData(new Uint8Array(0))).toThrow("adlist_size_invalid");
    expect(() => inspectAdData(bytes("dup.cn\ndup.cn"))).toThrow("adlist_not_strictly_sorted");
  });
});

describe("adlist classification", () => {
  beforeEach(() => {
    resetAdListCacheForTest();
  });

  it("blocks exact and subdomains, leaves unrelated domains alone", async () => {
    const { env } = await envWithRules();
    const lists = await ensureAdLists(env);
    expect(lists?.block).not.toBeNull();
    expect(classifyDomain(lists!, "doubleclick.net")).toBe("block");
    expect(classifyDomain(lists!, "ads.g.doubleclick.net")).toBe("block");
    expect(classifyDomain(lists!, "sub.hm.baidu.com")).toBe("block");
    // 后缀匹配必须按域边界，不能把 evil-hm.baidu.com 之类误伤
    expect(classifyDomain(lists!, "evildoubleclick.net")).toBe("none");
    expect(classifyDomain(lists!, "hm.baidu.com.evil.example")).toBe("none");
    expect(classifyDomain(lists!, "baidu.com")).toBe("none");
    expect(classifyDomain(lists!, "qq.com")).toBe("none");
  });

  it("skips single-label TLD lookups entirely", async () => {
    // 表里只有 "net"：查询 doubleclick.net 不应因为点分后缀命中 "net"
    const { env } = await envWithRules(undefined, {
      adlist: new TextEncoder().encode("net")
    });
    const lists = await ensureAdLists(env);
    expect(lists?.block).not.toBeNull();
    expect(classifyDomain(lists!, "doubleclick.net")).toBe("none");
    expect(classifyDomain(lists!, "net")).toBe("none");
  });

  it("allows allowlisted domains even when also blacklisted", async () => {
    const { env } = await envWithRules(undefined, {
      overrides: { ADBLOCK_ALLOWLIST: "cnzz.com safe.example" }
    });
    const lists = await ensureAdLists(env);
    expect(lists?.allow.has("cnzz.com")).toBe(true);
    expect(classifyDomain(lists!, "cnzz.com")).toBe("allow");
    expect(classifyDomain(lists!, "s.cnzz.com")).toBe("allow");
    expect(classifyDomain(lists!, "doubleclick.net")).toBe("block");
  });

  it("merges allowlist from KV text key", async () => {
    const { env, kv } = await envWithRules();
    await kv.put(ADLIST_ALLOWLIST_KEY, "doubleclick.net");
    const lists = await ensureAdLists(env);
    expect(lists?.allow.has("doubleclick.net")).toBe(true);
    expect(classifyDomain(lists!, "doubleclick.net")).toBe("allow");
  });
});

describe("adlist update pipeline", () => {
  beforeEach(() => {
    resetAdListCacheForTest();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  it("downloads, normalizes, sorts and atomically switches versions", async () => {
    const { env, kv } = await envWithRules(undefined, { adlist: null });
    const fetcher = textFetcher("#title\ncnzz.com\nZZZ.example\naaa.example\ncnzz.com");
    await expect(updateAdList(env, fetcher)).resolves.toBe("updated");

    const manifest = (await kv.get("adlist:active", "json")) as {
      active: string;
      previous: string | null;
    };
    expect(manifest.active).toMatch(/^adlist:data:/);
    expect(manifest.previous).toBeNull();
    const stored = new TextDecoder().decode(
      new Uint8Array((await kv.get(manifest.active, "arrayBuffer")) as ArrayBuffer)
    );
    expect(stored.split("\n")).toEqual(["aaa.example", "cnzz.com", "zzz.example"]);

    const lists = await getAdLists(env, Date.now(), true);
    expect(classifyDomain(lists!, "sub.zzz.example")).toBe("block");
  });

  it("reports unchanged when content matches the active version", async () => {
    const { env } = await envWithRules(undefined, { adlist: null });
    const fetcher = textFetcher("ads.a\nads.b");
    await expect(updateAdList(env, fetcher)).resolves.toBe("updated");
    await expect(updateAdList(env, fetcher)).resolves.toBe("unchanged");
  });

  it("rejects html responses and empty lists", async () => {
    const { env } = await envWithRules(undefined, { adlist: null });
    const htmlFetcher = vi.fn(async () => {
      return new Response("<html>blocked</html>", { headers: { "content-type": "text/html" } });
    }) as unknown as typeof fetch;
    await expect(updateAdList(env, htmlFetcher)).rejects.toThrow("adlist_download_html");

    const emptyFetcher = textFetcher("# only comments\n");
    await expect(updateAdList(env, emptyFetcher)).rejects.toThrow("adlist_empty");
  });

  it("keeps previous version for rollback and cleans obsolete keys", async () => {
    const { env, kv } = await envWithRules(undefined, { adlist: null });
    await updateAdList(env, textFetcher("ads.a\nads.b\nads.c"));
    const firstManifest = (await kv.get("adlist:active", "json")) as { active: string };
    const firstKey = firstManifest.active;

    await updateAdList(env, textFetcher("ads.d\nads.e"));
    const secondManifest = (await kv.get("adlist:active", "json")) as {
      active: string;
      previous: string | null;
    };
    expect(secondManifest.previous).toBe(firstKey);
    expect(secondManifest.active).not.toBe(firstKey);

    await updateAdList(env, textFetcher("ads.f\nads.g"));
    expect(kv.values.has(firstKey)).toBe(false);
    const thirdManifest = (await kv.get("adlist:active", "json")) as { previous: string | null };
    expect(thirdManifest.previous).toBe(secondManifest.active);
  });

  it("bootstraps on first query and backs off after a failed download", async () => {
    const { env } = await envWithRules(undefined, { adlist: null });
    const failing = vi.fn(async () => {
      throw new TypeError("network unreachable");
    });
    vi.stubGlobal("fetch", failing);
    const lists1 = await ensureAdLists(env);
    expect(lists1?.block ?? null).toBeNull();
    // 退避窗口内紧接着的第二次调用不得重复下载
    const lists2 = await ensureAdLists(env);
    expect(lists2?.block ?? null).toBeNull();
    expect(failing).toHaveBeenCalledTimes(1);

    // 退避状态复位后，恢复下载即可重新引导
    resetAdListCacheForTest();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        return new Response("doubleclick.net", { headers: { "content-type": "text/plain" } });
      })
    );
    const lists3 = await ensureAdLists(env);
    expect(classifyDomain(lists3!, "doubleclick.net")).toBe("block");
  });

  it("merges ADBLOCK_EXTRA_BLOCKLIST into the stored list", async () => {
    const { env } = await envWithRules(undefined, {
      adlist: null,
      overrides: { ADBLOCK_EXTRA_BLOCKLIST: "anti-ad-skipped.example, ads.extra.cn" }
    });
    // 模拟 anti-AD 出于防误伤豁免了 anti-ad-skipped.example
    await updateAdList(env, textFetcher("ads.a\nads.b"));
    const lists = await getAdLists(env, Date.now(), true);
    expect(classifyDomain(lists!, "anti-ad-skipped.example")).toBe("block");
    expect(classifyDomain(lists!, "sub.ads.extra.cn")).toBe("block");
    expect(classifyDomain(lists!, "ads.a")).toBe("block");
  });

  it("uses ADBLOCK_LIST_URL when configured and defaults to anti-AD", async () => {
    expect(DEFAULT_ADBLOCK_LIST_URL).toBe("https://anti-ad.net/domains.txt");
    const { env } = await envWithRules(undefined, {
      adlist: null,
      overrides: { ADBLOCK_LIST_URL: "https://mirror.example/domains.txt" }
    });
    const fetcher = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      expect(String(input)).toBe("https://mirror.example/domains.txt");
      // GitHub Release 资产是 302 跳转，必须跟随
      expect(init?.redirect).toBe("follow");
      return new Response("blocked.example", { headers: { "content-type": "text/plain" } });
    }) as unknown as typeof fetch;
    await updateAdList(env, fetcher);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("rejects redirects that land on plain http", async () => {
    const { env } = await envWithRules(undefined, { adlist: null });
    const fetcher = vi.fn(async () => {
      const response = new Response("blocked.example", {
        headers: { "content-type": "text/plain" }
      });
      Object.defineProperty(response, "url", { value: "http://mirror.example/list.txt" });
      return response;
    }) as unknown as typeof fetch;
    await expect(updateAdList(env, fetcher)).rejects.toThrow("adlist_insecure_redirect");
  });

  it("prunes redundant subdomains before storing", async () => {
    const { env, kv } = await envWithRules(undefined, { adlist: null });
    await updateAdList(
      env,
      textFetcher("ads.example.com\nexample.com\ntracker.example.com\nother.net")
    );
    const manifest = (await kv.get("adlist:active", "json")) as { active: string };
    const stored = new TextDecoder().decode(
      new Uint8Array((await kv.get(manifest.active, "arrayBuffer")) as ArrayBuffer)
    );
    expect(stored.split("\n")).toEqual(["example.com", "other.net"]);
  });

  describe("ADBLOCK_PREBUILT fast path", () => {    async function storedText(
      kv: Awaited<ReturnType<typeof envWithRules>>["kv"]
    ): Promise<string> {
      const manifest = (await kv.get("adlist:active", "json")) as { active: string };
      return new TextDecoder().decode(
        new Uint8Array((await kv.get(manifest.active, "arrayBuffer")) as ArrayBuffer)
      );
    }

    it("stores the prebuilt payload verbatim instead of re-parsing it", async () => {
      const { env, kv } = await envWithRules(undefined, {
        adlist: null,
        overrides: { ADBLOCK_PREBUILT: "ON" }
      });
      // 中间一行为 hosts 语法：完整路径会把它解析成 middle.example 并重排，
      // 直通路径必须原样落盘，否则说明解析链没有真的被跳过
      const payload = "aaa.example\n0.0.0.0 middle.example\nzzz.example";
      await expect(updateAdList(env, textFetcher(payload))).resolves.toBe("updated");
      expect(await storedText(kv)).toBe(payload);
      // 内容未变则不重复写 KV
      await expect(updateAdList(env, textFetcher(payload))).resolves.toBe("unchanged");
    });

    it("rejects an HTML interstitial even with a text/plain content type", async () => {
      const { env } = await envWithRules(undefined, {
        adlist: null,
        overrides: { ADBLOCK_PREBUILT: "true" }
      });
      await expect(
        updateAdList(env, textFetcher("<!doctype html><html><body>blocked</body></html>"))
      ).rejects.toThrow("adlist_html_response");
    });

    it("rejects CRLF line endings", async () => {
      const { env } = await envWithRules(undefined, {
        adlist: null,
        overrides: { ADBLOCK_PREBUILT: "1" }
      });
      await expect(
        updateAdList(env, textFetcher("aaa.example\r\nzzz.example"))
      ).rejects.toThrow("adlist_prebuilt_crlf");
    });

    it("falls back to the full merge path when ADBLOCK_EXTRA_BLOCKLIST is set", async () => {
      const { env, kv } = await envWithRules(undefined, {
        adlist: null,
        overrides: {
          ADBLOCK_PREBUILT: "true",
          ADBLOCK_EXTRA_BLOCKLIST: "extra.example"
        }
      });
      await expect(updateAdList(env, textFetcher("aaa.example"))).resolves.toBe("updated");
      // 走了完整路径：补充黑名单被并入并重新排序
      expect(await storedText(kv)).toBe("aaa.example\nextra.example");
    });
  });
});

describe("external sync mode", () => {
  beforeEach(() => {
    resetAdListCacheForTest();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  it("never bootstraps over the network when KV has no data yet", async () => {
    const { env } = await envWithRules(undefined, {
      adlist: null,
      overrides: { ADBLOCK_SYNC_MODE: "external" }
    });
    const fetchMock = vi.fn(async () => {
      return new Response("doubleclick.net", { headers: { "content-type": "text/plain" } });
    });
    vi.stubGlobal("fetch", fetchMock);

    const lists = await ensureAdLists(env);
    expect(lists?.block ?? null).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("still downloads when the mode stays worker", async () => {
    const { env } = await envWithRules(undefined, { adlist: null });
    const fetchMock = vi.fn(async () => {
      return new Response("doubleclick.net", { headers: { "content-type": "text/plain" } });
    });
    vi.stubGlobal("fetch", fetchMock);

    const lists = await ensureAdLists(env);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(classifyDomain(lists!, "doubleclick.net")).toBe("block");
  });
});

describe("adlist loading integrity", () => {
  beforeEach(() => {
    resetAdListCacheForTest();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  it("falls back to the previous version when active bytes mismatch manifest size", async () => {
    const { env, kv } = await envWithRules(undefined, { adlist: null });
    // 先放一版健康数据，作为可回退的 previous
    const previousVersion = await seedAdList(kv, makeAdListBytes());

    // 再伪造一份 active：字节数与 manifest.size 对不上（模拟写入被截断）
    await kv.put("adlist:data:broken", new TextEncoder().encode("aaa.example").buffer);
    await kv.put(
      ADLIST_MANIFEST_KEY,
      JSON.stringify({
        active: "adlist:data:broken",
        previous: previousVersion,
        sha256: "0".repeat(64),
        size: 4096,
        updatedAt: new Date(0).toISOString()
      })
    );

    const lists = await getAdLists(env, Date.now(), true);
    expect(lists?.block?.version).toBe(previousVersion);
    expect(classifyDomain(lists!, "doubleclick.net")).toBe("block");
  });
});

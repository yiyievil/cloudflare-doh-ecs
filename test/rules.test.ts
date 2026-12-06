import {
  buildRuleFirstByteBuckets,
  getRules,
  inspectRuleData,
  isDomesticDomain,
  resetRuleCacheForTest,
  updateRules
} from "../src/rules";
import type { RuleManifest } from "../src/types";
import { toArrayBuffer } from "../src/binary";
import { envWithRules, makeRuleBytes, MemoryKv } from "./helpers";

describe("byte-level rules", () => {
  beforeEach(() => resetRuleCacheForTest());

  const fixture = (data: Uint8Array) => {
    const index = inspectRuleData(data);
    return { data, index, plainBuckets: buildRuleFirstByteBuckets(data, index) };
  };

  it.each([
    ["LF without final newline", "\n", false],
    ["LF with final newline", "\n", true],
    ["CRLF without final newline", "\r\n", false],
    ["CRLF with final newline", "\r\n", true]
  ])("indexes %s", async (_name, newline, finalNewline) => {
    const data = makeRuleBytes(newline, finalNewline);
    const rules = fixture(data);
    expect(isDomesticDomain(rules, "0.zone")).toBe(true);
    expect(isDomesticDomain(rules, "www.qq.com")).toBe(true);
    expect(isDomesticDomain(rules, "img.news.qq.com")).toBe(true);
    expect(isDomesticDomain(rules, "z-last.cn")).toBe(true);
    expect(isDomesticDomain(rules, "exact.qq.net")).toBe(true);
    expect(isDomesticDomain(rules, "www.exact.qq.net")).toBe(false);
    expect(isDomesticDomain(rules, "fakeqq.com")).toBe(false);
    expect(isDomesticDomain(rules, "qq.com.example")).toBe(false);
    expect(isDomesticDomain(rules, "ignored.example")).toBe(false);
  });

  it("uses a manifest index for cold start and falls back for legacy manifests", async () => {
    const seeded = await envWithRules();
    const stored = seeded.kv.values.get(seeded.version) as ArrayBuffer;
    const data = new Uint8Array(stored);
    const index = inspectRuleData(data);
    const manifest = JSON.parse(seeded.kv.values.get("rules:active") as string) as RuleManifest;
    expect(manifest.index).toBeUndefined();

    const legacy = await getRules(seeded.env, 1000, true);
    expect(legacy?.index).toEqual(index);
    expect(isDomesticDomain(legacy!, "www.qq.com")).toBe(true);

    resetRuleCacheForTest();
    seeded.kv.values.set("rules:active", JSON.stringify({ ...manifest, index }));
    const indexed = await getRules(seeded.env, 2000, true);
    expect(indexed?.index).toEqual(index);
    expect(isDomesticDomain(indexed!, "img.news.qq.com")).toBe(true);
  });

  it("persists the index and patches legacy manifests on unchanged refresh", async () => {
    const kv = new MemoryKv();
    const rules = makeRuleBytes();
    const index = inspectRuleData(rules);
    const fetcher = vi.fn(async () =>
      new Response(toArrayBuffer(rules), {
        status: 200,
        headers: { "content-type": "text/plain" }
      })
    ) as unknown as typeof fetch;

    expect(await updateRules({ RULES_KV: kv.asBinding() }, fetcher)).toBe("updated");
    const manifest = JSON.parse(kv.values.get("rules:active") as string) as RuleManifest;
    expect(manifest.index).toEqual(index);

    delete manifest.index;
    kv.values.set("rules:active", JSON.stringify(manifest));
    resetRuleCacheForTest();
    expect(await updateRules({ RULES_KV: kv.asBinding() }, fetcher)).toBe("unchanged");
    const patched = JSON.parse(kv.values.get("rules:active") as string) as RuleManifest;
    expect(patched.index).toEqual(index);
  });

  it("skips single-label TLDs and confines plain lookup to first-byte buckets", () => {
    const rules = fixture(
      new TextEncoder().encode("a.com\ncom\nd.com\ne.com\nf.com\ng.com\nh.com\ni.com\nz.cn\n")
    );
    expect(isDomesticDomain(rules, "a.com")).toBe(true);
    expect(isDomesticDomain(rules, "com")).toBe(false);
    expect(isDomesticDomain(rules, "x.com")).toBe(false);
    expect((rules.plainBuckets[0x61 * 2] ?? 0)).toBeLessThan(
      rules.plainBuckets[0x61 * 2 + 1] ?? 0
    );
    expect(rules.plainBuckets[0x01 * 2]).toBe(rules.plainBuckets[0x01 * 2 + 1]);
  });

  it("rejects HTML, NUL, empty, unsorted and misordered rules", () => {
    const encode = (text: string) => new TextEncoder().encode(text);
    expect(() => inspectRuleData(encode("<html>" + "x".repeat(40)))).toThrowError(
      "rules_html_response"
    );
    expect(() => inspectRuleData(encode(`a.com\nb.com\n${"\0"}x\n${"c".repeat(30)}`))).toThrowError(
      "rules_non_ascii"
    );
    expect(() => inspectRuleData(encode("b.com\na.com\n" + "z.com\n".repeat(8)))).toThrowError(
      "rules_not_strictly_sorted"
    );
    expect(() =>
      inspectRuleData(encode("a.com\nfull:z.com\nb.com\n" + "c".repeat(30)))
    ).toThrowError("rules_region_order");
    expect(() => inspectRuleData(encode("a.com\n\n" + "z.com\n".repeat(10)))).toThrowError(
      "rules_empty_line"
    );
  });

  it("loads active rules and falls back to previous", async () => {
    const current = await envWithRules();
    const loaded = await getRules(current.env, 1000, true);
    expect(loaded?.version).toBe(current.version);
    expect(isDomesticDomain(loaded!, "qq.com")).toBe(true);

    resetRuleCacheForTest();
    const manifest = JSON.parse(
      current.kv.values.get("rules:active") as string
    ) as RuleManifest;
    manifest.previous = manifest.active;
    manifest.active = "rules:data:not-propagated";
    manifest.size = 123;
    current.kv.values.set("rules:active", JSON.stringify(manifest));
    const fallback = await getRules(current.env, 2000, true);
    expect(fallback?.version).toBe(current.version);
  });

  it("writes and verifies raw version data before switching manifest", async () => {
    const kv = new MemoryKv();
    const rules = makeRuleBytes();
    const response = new Response(toArrayBuffer(rules), {
      status: 200,
      headers: { "content-type": "text/plain" }
    });
    const fetcher = vi.fn(async (_input: string | URL | Request, _init?: RequestInit) =>
      response.clone()
    );
    const result = await updateRules(
      { RULES_KV: kv.asBinding() },
      fetcher as unknown as typeof fetch
    );
    expect(result).toBe("updated");
    expect(fetcher.mock.calls[0]?.[1]?.redirect).toBe("manual");
    const manifest = JSON.parse(kv.values.get("rules:active") as string) as RuleManifest;
    const stored = kv.values.get(manifest.active);
    expect(stored).toBeInstanceOf(ArrayBuffer);
    expect(new Uint8Array(stored as ArrayBuffer)).toEqual(rules);

    const unchanged = await updateRules(
      { RULES_KV: kv.asBinding() },
      fetcher as unknown as typeof fetch
    );
    expect(unchanged).toBe("unchanged");
  });

  it("does not switch manifest when KV readback verification fails", async () => {
    const kv = new MemoryKv();
    kv.failReadback = true;
    const rules = makeRuleBytes();
    const fetcher = vi.fn(async () =>
      new Response(toArrayBuffer(rules), { headers: { "content-type": "text/plain" } })
    );
    await expect(
      updateRules({ RULES_KV: kv.asBinding() }, fetcher as unknown as typeof fetch)
    ).rejects.toThrowError("rules_kv_verification_failed");
    expect(kv.values.has("rules:active")).toBe(false);
  });

  it("rejects bad downloads before writing KV", async () => {
    const kv = new MemoryKv();
    const html = vi.fn(async () =>
      new Response("<html>" + "x".repeat(40), {
        headers: { "content-type": "text/html" }
      })
    );
    await expect(
      updateRules({ RULES_KV: kv.asBinding() }, html as unknown as typeof fetch)
    ).rejects.toThrowError("rules_download_html");
    expect(kv.values.size).toBe(0);
  });
});

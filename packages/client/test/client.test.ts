import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseServerName } from "@hailprotocol/core";
import { vector } from "../../core/test/spec.ts";
import {
  Discovery,
  type Dns,
  encodePath,
  FAILURE_CACHE_MS,
  type Http,
  isNonPublic,
  ManualClock,
  MIN_CACHE_MS,
} from "../src/index.ts";

describe("isNonPublic", () => {
  const refused = [
    "127.0.0.1",
    "10.1.2.3",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "192.0.2.1",
    "198.51.100.7",
    "203.0.113.9",
    "224.0.0.1",
    "255.255.255.255",
    "198.18.0.1",
    "::",
    "::1",
    "fe80::1",
    "fc00::1",
    "fd12:3456::1",
    "ff02::1",
    "2001:db8::1",
    "::ffff:10.0.0.1",
    "::ffff:127.0.0.1",
    "64:ff9b::a00:1",
    "not an address",
    "1.2.3",
    "1.2.3.256",
  ];
  const allowed = [
    "34.64.10.1",
    "8.8.8.8",
    "172.32.0.1",
    "100.128.0.1",
    "2606:4700::6810:84e5",
    "2a00:1450:4001:80b::200e",
    "::ffff:34.64.10.1",
  ];
  for (const ip of refused) it(`refuses ${ip}`, () => assert.equal(isNonPublic(ip), true));
  for (const ip of allowed) it(`allows ${ip}`, () => assert.equal(isNonPublic(ip), false));
});

describe("encodePath", () => {
  it("matches the request signature vector", () => {
    const c = vector<{ cases: { targetUri: string }[] }>("request-signatures.json").cases.find(
      (x) => x.targetUri.includes("/resolve/"),
    );
    assert.ok(c);
    assert.ok(c.targetUri.endsWith(`/resolve/${encodePath("@jeamxn.assistant:example.com")}`));
    assert.equal(encodePath("~01M99JB59QX3PGS193SRMVA0WR"), "~01M99JB59QX3PGS193SRMVA0WR");
    assert.equal(encodePath("a b!*'()"), "a%20b%21%2A%27%28%29");
  });
});

describe("Discovery", () => {
  function setup(
    wellKnown: { status: number; body?: string; cacheControl?: string },
    addresses: Record<string, string[]>,
  ) {
    const clock = new ManualClock(1_796_709_545_000);
    let calls = 0;
    const http: Http = {
      async send(req) {
        calls++;
        assert.equal(req.url, "https://example.com/.well-known/hail/server");
        const headers: Record<string, string> = {};
        if (wellKnown.cacheControl) headers["cache-control"] = wellKnown.cacheControl;
        return {
          status: wellKnown.status,
          headers,
          body: new TextEncoder().encode(wellKnown.body ?? ""),
        };
      },
    };
    const dns: Dns = {
      async srv() {
        return { records: [], ttlS: 0 };
      },
      async addresses(host) {
        const a = addresses[host];
        if (!a) throw new Error(`NXDOMAIN ${host}`);
        return a;
      },
    };
    return { d: new Discovery({ http, dns, clock }), clock, calls: () => calls };
  }
  it("follows well-known and caches it for at least an hour", async () => {
    const s = setup(
      { status: 200, body: '{"hail.server":"hail.example.com"}', cacheControl: "max-age=60" },
      { "example.com": ["34.64.20.1"], "hail.example.com": ["34.64.20.2"] },
    );
    const t = await s.d.locate(parseServerName("example.com"));
    assert.deepEqual(t, { host: "hail.example.com", port: 443, via: "wellKnown" });
    s.clock.advance(MIN_CACHE_MS - 1);
    await s.d.locate(parseServerName("example.com"));
    assert.equal(s.calls(), 1);
    s.clock.advance(2);
    await s.d.locate(parseServerName("example.com"));
    assert.equal(s.calls(), 2);
  });
  it("does not follow a redirect and falls back to port 443", async () => {
    const s = setup({ status: 301 }, { "example.com": ["34.64.20.1"] });
    assert.deepEqual(await s.d.locate(parseServerName("example.com")), {
      host: "example.com",
      port: 443,
      via: "default",
    });
  });
  it("refuses a delegation into a private network and caches the failure", async () => {
    const s = setup(
      { status: 200, body: '{"hail.server":"hail.example.com"}' },
      { "example.com": ["34.64.20.1"], "hail.example.com": ["10.0.0.2"] },
    );
    await assert.rejects(s.d.locate(parseServerName("example.com")), /resolves to 10.0.0.2/);
    s.clock.advance(FAILURE_CACHE_MS - 1);
    await assert.rejects(s.d.locate(parseServerName("example.com")));
    assert.equal(s.calls(), 1);
  });
  it("uses an explicit port without well-known", async () => {
    const s = setup({ status: 500 }, { "example.com": ["34.64.20.1"] });
    assert.deepEqual(await s.d.locate(parseServerName("example.com:8448")), {
      host: "example.com",
      port: 8448,
      via: "explicitPort",
    });
    assert.equal(s.calls(), 0);
  });
});

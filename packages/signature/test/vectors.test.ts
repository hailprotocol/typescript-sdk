import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildServerKeys, type ServerKeys, utf8 } from "@hailprotocol/core";
import { testKey, vector } from "../../core/test/spec.ts";
import {
  contentDigest,
  type IncomingRequest,
  MemoryNonceStore,
  parseSignatureInput,
  type SignatureError,
  type SignedHeaders,
  signatureBase,
  signRequest,
  verifyRequest,
} from "../src/index.ts";

interface Case {
  name: string;
  key: string;
  method: string;
  targetUri: string;
  body: string;
  headers: SignedHeaders;
  signatureBase: string;
}

const cases = vector<{ cases: Case[] }>("request-signatures.json").cases;

function incoming(
  c: Case,
  headers: Record<string, string> = { ...c.headers },
  body = c.body,
): IncomingRequest {
  const lower = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    method: c.method,
    targetUri: c.targetUri,
    body: utf8(body),
    headers: { get: (n) => lower.get(n.toLowerCase()) ?? null },
  };
}

function keysFor(c: Case, old = false): (o: string) => Promise<ServerKeys> {
  const key = testKey(c.key);
  const validUntil = 2_000_000_000_000;
  return async () =>
    old
      ? buildServerKeys(
          [testKey("ara.ax ed25519:2025a")],
          { [key.keyId]: { key: key.publicB64, expiredTs: 1_700_000_000_000 } },
          validUntil,
        )
      : buildServerKeys([key], {}, validUntil);
}

for (const c of cases) {
  describe(`vectors/request-signatures.json ${c.name}`, () => {
    const p = parseSignatureInput(c.headers["Signature-Input"]);
    assert.ok(p);
    const created = p.created;
    it("digest, base and headers match byte for byte", () => {
      assert.equal(contentDigest(c.body), c.headers["Content-Digest"]);
      assert.equal(
        signatureBase(c.method, c.targetUri, contentDigest(c.body), "ara.ax", "example.com", p),
        c.signatureBase,
      );
      const h = signRequest(
        { method: c.method, targetUri: c.targetUri, body: c.body, destination: "example.com" },
        testKey(c.key),
        {
          created: p.created,
          expires: p.expires,
          nonce: p.nonce,
        },
      );
      assert.deepEqual(h, c.headers);
    });
    it("verifies once, then the nonce is spent", async () => {
      const nonces = new MemoryNonceStore();
      assert.equal(
        await verifyRequest(incoming(c), "example.com", created, nonces, keysFor(c)),
        "ara.ax",
      );
      await assert.rejects(
        verifyRequest(incoming(c), "example.com", created + 1, nonces, keysFor(c)),
        (e: SignatureError) => e.step === "replay",
      );
    });
    const bad: [string, () => IncomingRequest, number, string, string?][] = [
      [
        "missing Signature-Input",
        () => incoming(c, { ...c.headers, "Signature-Input": "" }),
        created,
        "input",
      ],
      [
        "extra covered component",
        () =>
          incoming(c, {
            ...c.headers,
            "Signature-Input": c.headers["Signature-Input"].replace(
              '"hail-destination")',
              '"hail-destination" "date")',
            ),
          }),
        created,
        "input",
      ],
      [
        "other alg",
        () =>
          incoming(c, {
            ...c.headers,
            "Signature-Input": c.headers["Signature-Input"].replace(
              'alg="ed25519"',
              'alg="rsa-pss-sha512"',
            ),
          }),
        created,
        "keyid",
      ],
      [
        "keyid of another server",
        () => incoming(c, { ...c.headers, "Hail-Origin": "example.org" }),
        created,
        "keyid",
      ],
      ["other destination", () => incoming(c), created, "destination", "example.org"],
      ["too early", () => incoming(c), created - 61, "time"],
      ["expired", () => incoming(c), created + 301, "time"],
      ["body changed", () => incoming(c, { ...c.headers }, `${c.body} `), created, "digest"],
      [
        "signature of other bytes",
        () =>
          incoming(c, {
            ...c.headers,
            Signature: cases.find((x) => x !== c)?.headers.Signature as string,
          }),
        created,
        "signature",
      ],
    ];
    for (const [name, req, now, step, dest] of bad) {
      it(`refuses: ${name}`, async () => {
        await assert.rejects(
          verifyRequest(req(), dest ?? "example.com", now, new MemoryNonceStore(), keysFor(c)),
          (e: SignatureError) => {
            assert.equal(e.step, step, e.message);
            return true;
          },
        );
      });
    }
    it("refuses a key that expired before created", async () => {
      await assert.rejects(
        verifyRequest(
          incoming(c),
          "example.com",
          created,
          new MemoryNonceStore(),
          keysFor(c, true),
        ),
        (e: SignatureError) => e.step === "key",
      );
    });
    it("a forged request does not use up the nonce", async () => {
      const nonces = new MemoryNonceStore();
      const forged = incoming(c, { ...c.headers, Signature: `hail=:${"A".repeat(86)}==:` });
      await assert.rejects(verifyRequest(forged, "example.com", created, nonces, keysFor(c)));
      assert.equal(
        await verifyRequest(incoming(c), "example.com", created, nonces, keysFor(c)),
        "ara.ax",
      );
    });
  });
}

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  type AgentCard,
  base64url,
  buildServerKeys,
  canonicalize,
  cardSigningInput,
  computeEventId,
  contentHash,
  contentHashInput,
  contentHashMatches,
  type HailEvent,
  hex,
  type IdentifierKind,
  isIdentifier,
  keysSigningInput,
  PATTERNS,
  parseHailUri,
  redact,
  type ServerKeys,
  SigningKey,
  sealOrigin,
  sequenceEvent,
  sha256,
  signCard,
  signingInput,
  utf8,
  verifyCard,
  verifySequenced,
  verifyServerKeys,
} from "../src/index.ts";
import { testKey, vector } from "./spec.ts";

const NOW = 1796709605000;

function keysOf(name: string): ServerKeys {
  const key = testKey(name);
  return buildServerKeys([key], {}, NOW + 86_400_000);
}

describe("vectors/keys.json", () => {
  const v = vector<{
    keys: { server: string; keyId: string; label: string; seedHex: string; publicKey: string }[];
  }>("keys.json");
  for (const k of v.keys) {
    it(`${k.server} ${k.keyId}`, () => {
      assert.equal(hex(sha256(utf8(k.label))), k.seedHex);
      assert.equal(SigningKey.fromLabel(k.server, k.keyId, k.label).publicB64, k.publicKey);
    });
  }
});

describe("vectors/jcs.json", () => {
  const v = vector<{ cases: { name: string; input: string; canonical: string }[] }>("jcs.json");
  for (const c of v.cases) {
    it(c.name, () => {
      assert.equal(canonicalize(JSON.parse(c.input)), c.canonical);
    });
  }
});

describe("vectors/identifiers.json", () => {
  const v = vector<{ valid: Record<string, string[]>; invalid: Record<string, string[]> }>(
    "identifiers.json",
  );
  const kinds = Object.keys(v.valid) as IdentifierKind[];
  it("lists only kinds this package knows", () => {
    for (const k of [...kinds, ...Object.keys(v.invalid)]) assert.ok(k in PATTERNS, k);
  });
  for (const kind of kinds) {
    it(`${kind} accepts exactly its valid strings`, () => {
      for (const s of v.valid[kind] ?? []) {
        assert.ok(isIdentifier(kind, s), `${kind} should accept ${s}`);
        for (const other of kinds)
          if (other !== kind) assert.ok(!isIdentifier(other, s), `${other} should not accept ${s}`);
      }
      for (const s of v.invalid[kind] ?? [])
        assert.ok(!isIdentifier(kind, s), `${kind} should reject ${s}`);
    });
  }
  it("hail URIs parse to what they name", () => {
    for (const s of v.valid.hailUri ?? []) assert.ok(parseHailUri(s).kind);
    assert.deepEqual(parseHailUri("hail://ara.ax/media/~01M99JB59QX3PGS193SRMVA0WR"), {
      kind: "media",
      server: "ara.ax",
      mediaId: "~01M99JB59QX3PGS193SRMVA0WR",
    });
  });
});

interface EventCase {
  name: string;
  originKey: string;
  hostKey: string;
  unsignedEvent: HailEvent;
  contentHashInput: string;
  contentHash: string;
  originSigningInput: string;
  originSignature: string;
  proposedEvent: HailEvent;
  depth: number;
  hostSigningInput: string;
  hostSignature: string;
  eventId: string;
  finalEvent: HailEvent;
  redactedEvent: HailEvent;
  redactedEventIdMatches: boolean;
}

describe("vectors/events.json", () => {
  const v = vector<{ cases: EventCase[] }>("events.json");
  for (const c of v.cases) {
    describe(c.name, () => {
      const origin = testKey(c.originKey);
      const host = testKey(c.hostKey);
      it("content hash input and hash", () => {
        assert.equal(contentHashInput(c.unsignedEvent), c.contentHashInput);
        assert.equal(contentHash(c.unsignedEvent), c.contentHash);
      });
      it("origin signing input, signature and proposed event", () => {
        const sealed = sealOrigin(c.unsignedEvent, origin);
        assert.equal(signingInput(sealed, "origin"), c.originSigningInput);
        assert.equal(sealed.signatures?.origin?.sig, c.originSignature);
        assert.deepEqual(sealed, c.proposedEvent);
      });
      it("host signing input, signature, event ID and final event", () => {
        const final = sequenceEvent(c.proposedEvent, c.depth, host);
        assert.equal(signingInput(final, "host"), c.hostSigningInput);
        assert.equal(final.signatures?.host?.sig, c.hostSignature);
        assert.equal(final.eventId, c.eventId);
        assert.deepEqual(final, c.finalEvent);
        assert.equal(base64url(sha256(c.hostSigningInput)), c.eventId.slice(1));
      });
      it("redaction keeps the event ID and both signatures", () => {
        const r = redact(c.finalEvent);
        assert.deepEqual(r, c.redactedEvent);
        assert.equal(computeEventId(r) === c.eventId, c.redactedEventIdMatches);
        verifySequenced(r, keysOf(c.originKey), keysOf(c.hostKey), false);
        assert.equal(contentHashMatches(r), false);
      });
      it("the final event verifies and a changed one does not", () => {
        verifySequenced(c.finalEvent, keysOf(c.originKey), keysOf(c.hostKey));
        const changed = structuredClone(c.finalEvent);
        changed.originTs += 1;
        assert.throws(() => verifySequenced(changed, keysOf(c.originKey), keysOf(c.hostKey)));
      });
    });
  }
});

describe("vectors/card-signature.json", () => {
  const v = vector<{
    key: string;
    card: AgentCard;
    protectedHeader: Record<string, string>;
    protected: string;
    canonicalPayload: string;
    signingInput: string;
    signature: string;
    signedCard: AgentCard;
  }>("card-signature.json");
  const key = testKey(v.key);
  it("protected header, payload and signing input", () => {
    const s = cardSigningInput(v.card, v.protectedHeader);
    assert.equal(s.protectedB64, v.protected);
    assert.equal(s.payloadB64, base64url(utf8(v.canonicalPayload)));
    assert.equal(s.input, v.signingInput);
  });
  it("signs to the vector", () => {
    assert.deepEqual(signCard(v.card, key), v.signedCard);
  });
  it("verifies with the server key document and refuses a changed card", () => {
    const keys = keysOf(v.key);
    assert.equal(verifyCard(v.signedCard, keys, NOW).handle, "@krisamin.assistant:ara.ax");
    const changed = structuredClone(v.signedCard);
    changed.name = "someone else";
    assert.throws(() => verifyCard(changed, keys, NOW), /does not verify/);
    assert.throws(
      () => verifyCard(v.signedCard, keysOf("example.com ed25519:2026a"), NOW),
      /not on example.com/,
    );
  });
});

describe("vectors/server-keys.json", () => {
  const v = vector<{ signingInput: string; document: ServerKeys }>("server-keys.json");
  it("signing input and document", () => {
    assert.equal(keysSigningInput(v.document), v.signingInput);
    const current = testKey("ara.ax ed25519:2026a");
    const old = testKey("ara.ax ed25519:2025a");
    const expiredTs = v.document.oldVerifyKeys?.["ed25519:2025a"]?.expiredTs as number;
    const built = buildServerKeys(
      [current],
      { [old.keyId]: { key: old.publicB64, expiredTs } },
      v.document.validUntilTs,
    );
    assert.deepEqual(built, v.document);
  });
  it("verifies, and refuses another server name or a changed document", () => {
    verifyServerKeys(v.document, "ara.ax");
    assert.throws(() => verifyServerKeys(v.document, "example.com"));
    const changed = structuredClone(v.document);
    changed.validUntilTs += 1;
    assert.throws(() => verifyServerKeys(changed, "ara.ax"), /does not verify/);
  });
});

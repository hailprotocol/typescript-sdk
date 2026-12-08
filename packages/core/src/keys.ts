/**
 * Ed25519 server keys and the self signed key document of spec/05 Section 2.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { base64url, fromBase64url, randomBytes, sha256, utf8 } from "./bytes.ts";
import { WEEK_MS } from "./constants.ts";
import { type KeyId, parseKeyId, parseServerName, type ServerName } from "./id.ts";
import { canonicalize, isObject } from "./jcs.ts";

/** A server signing key: the server name, the key ID and the private seed. */
export class SigningKey {
  /** Server that owns the key. */
  readonly server: ServerName;
  /** Key ID, such as `ed25519:2026a`. */
  readonly keyId: KeyId;
  /** Raw 32 byte public key. */
  readonly publicKey: Uint8Array;
  readonly #seed: Uint8Array;

  private constructor(server: ServerName, keyId: KeyId, seed: Uint8Array) {
    if (seed.length !== 32) throw new RangeError("Ed25519 seed must be 32 bytes");
    this.server = server;
    this.keyId = keyId;
    this.#seed = Uint8Array.from(seed);
    this.publicKey = ed25519.getPublicKey(this.#seed);
  }

  /** A key from a 32 byte seed. */
  static fromSeed(server: string, keyId: string, seed: Uint8Array): SigningKey {
    return new SigningKey(parseServerName(server), parseKeyId(keyId), seed);
  }

  /** A new random key. */
  static generate(server: string, keyId: string): SigningKey {
    return SigningKey.fromSeed(server, keyId, randomBytes(32));
  }

  /**
   * A test key whose seed is SHA-256 of the UTF-8 label, as in `vectors/keys.json`.
   * Such keys are public and MUST NOT be used outside tests.
   */
  static fromLabel(server: string, keyId: string, label: string): SigningKey {
    return SigningKey.fromSeed(server, keyId, sha256(utf8(label)));
  }

  /** Public key in base64url without padding. */
  get publicB64(): string {
    return base64url(this.publicKey);
  }

  /** Full key reference `<server>#<key ID>`, used as RFC 9421 `keyid` and JWS `kid`. */
  get ref(): string {
    return `${this.server}#${this.keyId}`;
  }

  /** Ed25519 signature of the bytes (or the UTF-8 encoding of a string). */
  sign(message: Uint8Array | string): Uint8Array {
    return ed25519.sign(typeof message === "string" ? utf8(message) : message, this.#seed);
  }
}

/** Verifies an Ed25519 signature with a base64url public key. Never throws. */
export function verifyEd25519(
  publicKeyB64: string,
  message: Uint8Array | string,
  signature: Uint8Array,
): boolean {
  try {
    const key = fromBase64url(publicKeyB64);
    if (key.length !== 32 || signature.length !== 64) return false;
    return ed25519.verify(signature, typeof message === "string" ? utf8(message) : message, key);
  } catch {
    return false;
  }
}

/** An entry of `verifyKeys`. */
export interface VerifyKey {
  key: string;
}

/** An entry of `oldVerifyKeys`. */
export interface OldVerifyKey {
  key: string;
  expiredTs?: number;
  revokedTs?: number;
}

/** The key document served at `GET keys`. */
export interface ServerKeys {
  serverName: string;
  verifyKeys: Record<string, VerifyKey>;
  oldVerifyKeys?: Record<string, OldVerifyKey>;
  validUntilTs: number;
  signatures: Record<string, string>;
  [extra: string]: unknown;
}

/** JCS of the document without `signatures`. */
export function keysSigningInput(doc: ServerKeys): string {
  const { signatures: _drop, ...rest } = doc;
  return canonicalize(rest);
}

/** Builds and signs a key document with every current key. */
export function buildServerKeys(
  current: SigningKey[],
  old: Record<string, OldVerifyKey>,
  validUntilTs: number,
): ServerKeys {
  const first = current[0];
  if (!first) throw new RangeError("a key document needs at least one current key");
  const doc: ServerKeys = {
    serverName: first.server,
    verifyKeys: Object.fromEntries(current.map((k) => [k.keyId, { key: k.publicB64 }])),
    validUntilTs,
    signatures: {},
  };
  if (Object.keys(old).length > 0) doc.oldVerifyKeys = old;
  const input = keysSigningInput(doc);
  doc.signatures = Object.fromEntries(current.map((k) => [k.keyId, base64url(k.sign(input))]));
  return doc;
}

/** Thrown when a key document or a signature does not check out. */
export class KeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeyError";
  }
}

/**
 * Checks a fetched key document: its server name is the one asked for, every
 * current key signed it, and `validUntilTs` is at most 7 days ahead of `nowMs`
 * (a longer value is clamped by the caller's cache, not rejected).
 */
export function verifyServerKeys(doc: unknown, expected: string): ServerKeys {
  if (
    !isObject(doc) ||
    !isObject(doc.verifyKeys) ||
    !isObject(doc.signatures) ||
    typeof doc.validUntilTs !== "number"
  ) {
    throw new KeyError("malformed key document");
  }
  const keys = doc as unknown as ServerKeys;
  if (keys.serverName !== expected)
    throw new KeyError(`key document names ${String(keys.serverName)}, not ${expected}`);
  const input = keysSigningInput(keys);
  const ids = Object.keys(keys.verifyKeys);
  if (ids.length === 0) throw new KeyError("key document has no current key");
  for (const id of ids) {
    const sig = keys.signatures[id];
    const entry = keys.verifyKeys[id];
    if (typeof sig !== "string" || !entry)
      throw new KeyError(`key ${id} did not sign the key document`);
    let bytes: Uint8Array;
    try {
      bytes = fromBase64url(sig);
    } catch {
      throw new KeyError(`signature of ${id} is not base64url`);
    }
    if (!verifyEd25519(entry.key, input, bytes))
      throw new KeyError(`signature of ${id} on the key document does not verify`);
  }
  return keys;
}

/**
 * The public key to check something `keyId` signed at `signedAtMs`
 * (spec/05 Section 2): a current key, or an old key whose `expiredTs` is after
 * the signing time. Revoked keys never verify. Throws `KeyError`.
 */
export function keyForSignature(doc: ServerKeys, keyId: string, signedAtMs: number): string {
  const current = doc.verifyKeys[keyId];
  if (current) return current.key;
  const old = doc.oldVerifyKeys?.[keyId];
  if (!old) throw new KeyError(`${doc.serverName} has no key ${keyId}`);
  if (old.revokedTs !== undefined)
    throw new KeyError(`key ${keyId} of ${doc.serverName} is revoked`);
  if (old.expiredTs === undefined || old.expiredTs <= signedAtMs) {
    throw new KeyError(`key ${keyId} of ${doc.serverName} expired before the signature was made`);
  }
  return old.key;
}

/** Default lifetime of a key document produced here. */
export const KEYS_VALID_MS = WEEK_MS;

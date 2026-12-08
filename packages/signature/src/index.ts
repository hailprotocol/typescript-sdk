/**
 * RFC 9421 HTTP Message Signatures with the Hail profile of spec/05 Section 3:
 * label `hail`, five covered components, RFC 9530 `Content-Digest`, Ed25519.
 *
 * @packageDocumentation
 */
import {
  base64,
  base64url,
  bytesEqual,
  fromBase64,
  isIdentifier,
  type KeyError,
  keyForSignature,
  randomBytes,
  type ServerKeys,
  type ServerName,
  type SigningKey,
  sha256,
  utf8,
  verifyEd25519,
} from "@hailprotocol/core";

/** Signature label. */
export const LABEL = "hail";
/** Covered components, in the order the spec fixes. */
export const COVERED = [
  "@method",
  "@target-uri",
  "content-digest",
  "hail-origin",
  "hail-destination",
] as const;
/** Longest allowed `expires` minus `created`, in seconds. */
export const MAX_LIFETIME_S = 300;
/** Clock skew allowed before `created`, in seconds. */
export const CLOCK_SKEW_S = 60;
/** How long a nonce is remembered, in seconds. */
export const NONCE_WINDOW_S = 600;

/** Signature parameters. */
export interface SignatureParams {
  created: number;
  expires: number;
  nonce: string;
  keyid: string;
  alg: string;
}

/** The four headers a signed request carries besides `Content-Digest`. */
export interface SignedHeaders {
  "Content-Digest": string;
  "Hail-Origin": string;
  "Hail-Destination": string;
  "Signature-Input": string;
  Signature: string;
}

/** `sha-256=:<base64>:` of the body (RFC 9530). An absent body is the empty body. */
export function contentDigest(body: Uint8Array | string = ""): string {
  return `sha-256=:${base64(sha256(typeof body === "string" ? utf8(body) : body))}:`;
}

const COVERED_LIST = `(${COVERED.map((c) => `"${c}"`).join(" ")})`;

/** The inner list and parameters, as they appear after `hail=` and after `"@signature-params": `. */
export function serializeParams(p: SignatureParams): string {
  return `${COVERED_LIST};created=${p.created};expires=${p.expires};nonce="${p.nonce}";keyid="${p.keyid}";alg="${p.alg}"`;
}

/** The RFC 9421 signature base for the Hail components. */
export function signatureBase(
  method: string,
  targetUri: string,
  digest: string,
  origin: string,
  destination: string,
  p: SignatureParams,
): string {
  return [
    `"@method": ${method.toUpperCase()}`,
    `"@target-uri": ${targetUri}`,
    `"content-digest": ${digest}`,
    `"hail-origin": ${origin}`,
    `"hail-destination": ${destination}`,
    `"@signature-params": ${serializeParams(p)}`,
  ].join("\n");
}

/** A fresh nonce: 16 random bytes in base64url, 22 characters. */
export function newNonce(): string {
  return base64url(randomBytes(16));
}

/** What to sign. */
export interface OutgoingRequest {
  method: string;
  /** Full URL as sent, including scheme, host, port, path and query. */
  targetUri: string;
  body?: Uint8Array | string;
  /** Server name of the receiver, not the delegated host. */
  destination: ServerName | string;
}

/** Fixed time and nonce, for tests and for vectors. */
export interface SignWindow {
  created: number;
  expires: number;
  nonce: string;
}

/** Signs a request with a server key and returns the five headers to add. */
export function signRequest(
  req: OutgoingRequest,
  key: SigningKey,
  window: SignWindow | { nowS: number; lifetimeS?: number },
): SignedHeaders {
  const w: SignWindow =
    "nonce" in window
      ? window
      : {
          created: window.nowS,
          expires: window.nowS + (window.lifetimeS ?? MAX_LIFETIME_S),
          nonce: newNonce(),
        };
  const params: SignatureParams = { ...w, keyid: key.ref, alg: "ed25519" };
  const digest = contentDigest(req.body ?? "");
  const base = signatureBase(
    req.method,
    req.targetUri,
    digest,
    key.server,
    req.destination,
    params,
  );
  return {
    "Content-Digest": digest,
    "Hail-Origin": key.server,
    "Hail-Destination": req.destination,
    "Signature-Input": `${LABEL}=${serializeParams(params)}`,
    Signature: `${LABEL}=:${base64(key.sign(base))}:`,
  };
}

/** Which check of spec/05 Section 3.1 failed. Every one answers 401 `HAIL_UNAUTHORIZED`. */
export type SignatureFailure =
  | "input"
  | "keyid"
  | "destination"
  | "time"
  | "replay"
  | "digest"
  | "key"
  | "signature";

/** A request signature that does not check out. */
export class SignatureError extends Error {
  /** The failed step. */
  readonly step: SignatureFailure;
  constructor(step: SignatureFailure, message: string) {
    super(message);
    this.name = "SignatureError";
    this.step = step;
  }
}

/** Remembers nonces per origin for `NONCE_WINDOW_S`. Replace with a shared store when running several processes. */
export interface NonceStore {
  seen(origin: string, nonce: string, nowS: number): boolean | Promise<boolean>;
  record(origin: string, nonce: string, nowS: number): void | Promise<void>;
}

/** A `NonceStore` in memory. */
export class MemoryNonceStore implements NonceStore {
  readonly #seen = new Map<string, number>();

  seen(origin: string, nonce: string, nowS: number): boolean {
    const at = this.#seen.get(`${origin} ${nonce}`);
    return at !== undefined && nowS - at < NONCE_WINDOW_S;
  }

  record(origin: string, nonce: string, nowS: number): void {
    if (this.#seen.size > 10_000)
      for (const [k, at] of this.#seen) if (nowS - at >= NONCE_WINDOW_S) this.#seen.delete(k);
    this.#seen.set(`${origin} ${nonce}`, nowS);
  }
}

/** A received request. Header values are as received; missing ones are `undefined` or `null`. */
export interface IncomingRequest {
  method: string;
  /** Full URL the client used: scheme, the host it connected to, the original path and query. */
  targetUri: string;
  body: Uint8Array;
  headers: { get(name: string): string | null | undefined };
}

/** Result of steps 1 to 6: who claims to sign, with what. Call `finish` with their key document. */
export interface PendingSignature {
  origin: ServerName;
  keyId: string;
  params: SignatureParams;
  base: string;
  signature: Uint8Array;
}

function findEntry(header: string | null | undefined): string | undefined {
  if (!header) return undefined;
  // Hail sends one signature; accept a list of entries and pick ours.
  return header
    .split(/,\s*(?=[a-z*][a-z0-9_.*-]*=)/)
    .map((s) => s.trim())
    .find((s) => s.startsWith(`${LABEL}=`));
}

/** Parses the `hail` entry of `Signature-Input`. Exactly the covered list, each parameter once, nothing else. */
export function parseSignatureInput(
  header: string | null | undefined,
): SignatureParams | undefined {
  const entry = findEntry(header);
  if (!entry) return undefined;
  const rest = entry.slice(LABEL.length + 1);
  if (!rest.startsWith(COVERED_LIST)) return undefined;
  const tail = rest.slice(COVERED_LIST.length);
  if (tail !== "" && !tail.startsWith(";")) return undefined;
  const found: Partial<Record<keyof SignatureParams, string | number>> = {};
  for (const item of tail.split(";").slice(1)) {
    const eq = item.indexOf("=");
    if (eq < 0) return undefined;
    const name = item.slice(0, eq);
    const value = item.slice(eq + 1);
    if (!["created", "expires", "nonce", "keyid", "alg"].includes(name) || name in found)
      return undefined;
    if (name === "created" || name === "expires") {
      if (!/^[0-9]{1,15}$/.test(value)) return undefined;
      found[name] = Number(value);
    } else {
      const m = /^"([^"\\]*)"$/.exec(value);
      if (!m) return undefined;
      found[name as "nonce" | "keyid" | "alg"] = m[1] as string;
    }
  }
  const { created, expires, nonce, keyid, alg } = found;
  if (
    typeof created !== "number" ||
    typeof expires !== "number" ||
    typeof nonce !== "string" ||
    typeof keyid !== "string" ||
    typeof alg !== "string"
  ) {
    return undefined;
  }
  return { created, expires, nonce, keyid, alg };
}

function nonceOk(nonce: string): boolean {
  return /^[A-Za-z0-9_-]{16,}$/.test(nonce);
}

/**
 * Steps 1 to 6 of spec/05 Section 3.1 against `thisServer`. Throws
 * `SignatureError`. The nonce is only checked here; `finishSignature`
 * records it after the signature verifies, so a forged request cannot use up
 * the nonce of a genuine one.
 */
export async function precheckSignature(
  req: IncomingRequest,
  thisServer: ServerName | string,
  nowS: number,
  nonces: NonceStore,
): Promise<PendingSignature> {
  // 1.
  const params = parseSignatureInput(req.headers.get("signature-input"));
  if (!params) throw new SignatureError("input", "Signature-Input has no valid hail entry");
  // 2.
  if (params.alg !== "ed25519") throw new SignatureError("keyid", "alg must be ed25519");
  const hash = params.keyid.indexOf("#");
  const keyServer = hash < 0 ? "" : params.keyid.slice(0, hash);
  const keyId = hash < 0 ? "" : params.keyid.slice(hash + 1);
  const origin = req.headers.get("hail-origin") ?? "";
  if (
    !isIdentifier("serverName", keyServer) ||
    !isIdentifier("keyId", keyId) ||
    keyServer !== origin
  ) {
    throw new SignatureError("keyid", "keyid must name a key of the server in Hail-Origin");
  }
  // 3.
  if (req.headers.get("hail-destination") !== thisServer)
    throw new SignatureError("destination", "Hail-Destination is not this server");
  // 4.
  if (
    nowS + CLOCK_SKEW_S < params.created ||
    nowS > params.expires ||
    params.expires < params.created ||
    params.expires - params.created > MAX_LIFETIME_S
  ) {
    throw new SignatureError("time", "signature is outside its time window");
  }
  // 5.
  if (!nonceOk(params.nonce) || (await nonces.seen(origin, params.nonce, nowS)))
    throw new SignatureError("replay", "nonce was already used");
  // 6.
  const digest = contentDigest(req.body);
  const sent = req.headers.get("content-digest") ?? "";
  if (!bytesEqual(utf8(sent), utf8(digest)))
    throw new SignatureError("digest", "Content-Digest does not match the body");
  const sigEntry = findEntry(req.headers.get("signature"));
  const m = sigEntry ? /^hail=:([A-Za-z0-9+/]*={0,2}):$/.exec(sigEntry) : null;
  let signature: Uint8Array;
  try {
    signature = fromBase64(m?.[1] ?? "!");
  } catch {
    throw new SignatureError("signature", "Signature has no valid hail entry");
  }
  const base = signatureBase(req.method, req.targetUri, digest, origin, thisServer, params);
  return { origin: origin as ServerName, keyId, params, base, signature };
}

/** Steps 7 and 8 with the origin's checked key document, then records the nonce. Returns the origin. */
export async function finishSignature(
  p: PendingSignature,
  keys: ServerKeys,
  nonces: NonceStore,
  nowS: number,
): Promise<ServerName> {
  if (keys.serverName !== p.origin)
    throw new SignatureError("key", "key document is for another server");
  let key: string;
  try {
    key = keyForSignature(keys, p.keyId, p.params.created * 1000);
  } catch (e) {
    throw new SignatureError("key", (e as KeyError).message);
  }
  if (!verifyEd25519(key, p.base, p.signature))
    throw new SignatureError("signature", "signature does not verify");
  if (await nonces.seen(p.origin, p.params.nonce, nowS))
    throw new SignatureError("replay", "nonce was already used");
  await nonces.record(p.origin, p.params.nonce, nowS);
  return p.origin;
}

/**
 * All eight steps. `keysOf` returns the checked key document of the origin
 * (from a cache or `GET keys`); it is called only after steps 1 to 6 pass.
 */
export async function verifyRequest(
  req: IncomingRequest,
  thisServer: ServerName | string,
  nowS: number,
  nonces: NonceStore,
  keysOf: (origin: ServerName) => Promise<ServerKeys>,
): Promise<ServerName> {
  const pending = await precheckSignature(req, thisServer, nowS, nonces);
  let keys: ServerKeys;
  try {
    keys = await keysOf(pending.origin);
  } catch (e) {
    throw new SignatureError(
      "key",
      `cannot get the keys of ${pending.origin}: ${(e as Error).message}`,
    );
  }
  return finishSignature(pending, keys, nonces, nowS);
}

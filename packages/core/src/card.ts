/**
 * Agent Cards with the Hail extension and their A2A v1.0 JWS signatures
 * (spec/05 Section 5, spec/10).
 */
import { base64url, fromBase64url, fromUtf8, utf8 } from "./bytes.ts";
import { EXTENSION_URI } from "./constants.ts";
import { type Handle, isIdentifier, type PrincipalId, type SkillId, serverNameOf } from "./id.ts";
import { canonicalize, clone, isObject, type JsonObject } from "./jcs.ts";
import {
  KeyError,
  keyForSignature,
  type ServerKeys,
  type SigningKey,
  verifyEd25519,
} from "./keys.ts";

/** Kind of principal. */
export type PrincipalKind = "person" | "agent" | "service";
/** Contact policy of spec/08 Section 2. */
export type ContactPolicy = "owner" | "organization" | "contacts" | "knock" | "open";

/** `params` of the Hail card extension. */
export interface HailParams {
  principalId: PrincipalId;
  handle: Handle;
  /** When the principal got `handle`, by its homeserver clock (spec/10 Section 1). */
  handleChangedTs: number;
  kind: PrincipalKind;
  owner?: PrincipalId;
  contactPolicy: ContactPolicy;
  publicSkills?: SkillId[];
  badge?: "verified" | "card-only" | "local";
  [extra: string]: unknown;
}

/** One JWS signature of an Agent Card. */
export interface CardSignature {
  protected: string;
  signature: string;
  header?: JsonObject;
}

/** An A2A v1.0 Agent Card. Only the parts Hail reads are typed. */
export interface AgentCard {
  name: string;
  signatures?: CardSignature[];
  [field: string]: unknown;
}

/** The extension entry for a card. */
export function cardExtension(params: HailParams): JsonObject {
  return {
    uri: EXTENSION_URI,
    description: "Hail address, owner and contact policy.",
    required: false,
    params: clone(params) as unknown as JsonObject,
  };
}

/** The Hail params of a card, or `undefined` when the card does not declare the extension. */
export function hailParams(card: AgentCard): HailParams | undefined {
  const caps = card.capabilities;
  if (!isObject(caps) || !Array.isArray(caps.extensions)) return undefined;
  for (const ext of caps.extensions) {
    if (isObject(ext) && ext.uri === EXTENSION_URI && isObject(ext.params))
      return ext.params as unknown as HailParams;
  }
  return undefined;
}

/** Protected header, payload and signing input of a card signature. */
export function cardSigningInput(
  card: AgentCard,
  header: JsonObject,
): { protectedB64: string; payloadB64: string; input: string } {
  const { signatures: _drop, ...rest } = card;
  const protectedB64 = base64url(utf8(canonicalize(header)));
  const payloadB64 = base64url(utf8(canonicalize(rest)));
  return { protectedB64, payloadB64, input: `${protectedB64}.${payloadB64}` };
}

/** Signs a card with a server key. Existing signatures are replaced. */
export function signCard(card: AgentCard, key: SigningKey): AgentCard {
  const header = { alg: "Ed25519", kid: key.ref, typ: "JOSE" };
  const { protectedB64, input } = cardSigningInput(card, header);
  const { signatures: _drop, ...rest } = clone(card);
  return {
    ...rest,
    signatures: [{ protected: protectedB64, signature: base64url(key.sign(input)) }],
  } as AgentCard;
}

/** Thrown when a card does not verify. */
export class CardError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CardError";
  }
}

/**
 * Verifies a card against the key document of the server that hosts the
 * principal (spec/05 Section 5): a JWS whose `kid` is a key of that server,
 * `alg` `Ed25519` or `EdDSA`, and the principal ID in the extension on that
 * server. `jku` is ignored. Returns the Hail params.
 */
export function verifyCard(card: AgentCard, keys: ServerKeys, nowMs: number): HailParams {
  const params = hailParams(card);
  if (!params) throw new CardError("card has no Hail extension");
  if (!isIdentifier("principalId", params.principalId))
    throw new CardError("principalId in the card is not valid");
  if (serverNameOf(params.principalId) !== keys.serverName)
    throw new CardError(`principal ${params.principalId} is not on ${keys.serverName}`);
  const list = Array.isArray(card.signatures) ? card.signatures : [];
  if (list.length === 0) throw new CardError("card is not signed");
  let last = "no signature by the server key";
  for (const s of list) {
    let header: unknown;
    try {
      header = JSON.parse(fromUtf8(fromBase64url(s.protected)));
    } catch {
      last = "protected header is not base64url JSON";
      continue;
    }
    if (!isObject(header) || typeof header.kid !== "string") {
      last = "protected header has no kid";
      continue;
    }
    if (header.alg !== "Ed25519" && header.alg !== "EdDSA") {
      last = `alg ${String(header.alg)} is not Ed25519`;
      continue;
    }
    const hash = header.kid.indexOf("#");
    if (hash < 0 || header.kid.slice(0, hash) !== keys.serverName) {
      last = `kid ${header.kid} is not a key of ${keys.serverName}`;
      continue;
    }
    let key: string;
    try {
      key = keyForSignature(keys, header.kid.slice(hash + 1), nowMs);
    } catch (e) {
      last = (e as KeyError).message;
      continue;
    }
    const { signatures: _drop, ...rest } = card;
    const input = `${s.protected}.${base64url(utf8(canonicalize(rest)))}`;
    let sig: Uint8Array;
    try {
      sig = fromBase64url(s.signature);
    } catch {
      last = "signature is not base64url";
      continue;
    }
    if (verifyEd25519(key, input, sig)) return params;
    last = "card signature does not verify";
  }
  throw new CardError(last);
}

export { KeyError };

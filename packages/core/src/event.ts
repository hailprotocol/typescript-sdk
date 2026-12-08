/**
 * Events, content hash, redaction, the two signatures and the event ID (spec/06 Section 5).
 */
import { base64url, fromBase64url, sha256 } from "./bytes.ts";
import type { Chain } from "./chain.ts";
import type { ConversationId, EventId, PrincipalId } from "./id.ts";
import { serverNameOf } from "./id.ts";
import { canonicalize, clone, isObject, type JsonObject } from "./jcs.ts";
import {
  type KeyError,
  keyForSignature,
  type ServerKeys,
  type SigningKey,
  verifyEd25519,
} from "./keys.ts";

/** One event signature. */
export interface EventSignature {
  server: string;
  keyId: string;
  sig: string;
}

/** An event, as built by its origin (proposed) or after sequencing by the host. */
export interface HailEvent {
  type: string;
  conversation: ConversationId;
  sender: PrincipalId;
  onBehalfOf?: PrincipalId;
  originTs: number;
  chain?: Chain;
  content: JsonObject;
  hashes?: { sha256: string };
  signatures?: { origin?: EventSignature; host?: EventSignature };
  depth?: number;
  eventId?: EventId;
  unsigned?: JsonObject;
  [extra: string]: unknown;
}

/** Content keys that survive redaction, per event type. Other types keep nothing. */
export const REDACTION_KEEP: Readonly<Record<string, readonly string[]>> = {
  "hail.conversation.create": ["version", "kind", "creator"],
  "hail.conversation.config": ["joinRule", "historyVisibility"],
  "hail.conversation.tombstone": ["successor"],
  "hail.member": ["membership", "principal"],
  "hail.message": [],
  "hail.task.request": ["taskId", "skill", "performer"],
  "hail.task.status": ["taskId", "state"],
  "hail.task.artifact": ["taskId"],
  "hail.task.cancel": ["taskId"],
  "hail.redaction": ["redacts"],
};

/** Top level fields a redacted event keeps. */
export const ENVELOPE_KEEP: readonly string[] = [
  "type",
  "conversation",
  "sender",
  "onBehalfOf",
  "originTs",
  "depth",
  "chain",
  "hashes",
  "eventId",
  "signatures",
  "content",
];

/** The redacted form of an event (spec/06 Section 5). */
export function redact(event: HailEvent): HailEvent {
  const out: Record<string, unknown> = {};
  for (const key of ENVELOPE_KEEP) if (key in event) out[key] = clone(event[key]);
  const keep = REDACTION_KEEP[event.type] ?? [];
  const content: JsonObject = {};
  for (const key of keep) {
    const v = event.content?.[key];
    if (v !== undefined) content[key] = clone(v);
  }
  out.content = content;
  return out as HailEvent;
}

function without(event: HailEvent, keys: readonly string[]): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...event };
  for (const k of keys) delete copy[k];
  return copy;
}

/** JCS of the full event without `signatures`, `unsigned`, `eventId`, `hashes` and `depth`. */
export function contentHashInput(event: HailEvent): string {
  return canonicalize(without(event, ["signatures", "unsigned", "eventId", "hashes", "depth"]));
}

/** `hashes.sha256` of an event. */
export function contentHash(event: HailEvent): string {
  return base64url(sha256(contentHashInput(event)));
}

/** Who signs: the origin (no depth) or the host (with depth). */
export type SigningRole = "origin" | "host";

/** JCS of the redacted event without `signatures` and `eventId`, and without `depth` for the origin. */
export function signingInput(event: HailEvent, role: SigningRole): string {
  const r = without(
    redact(event),
    role === "origin" ? ["signatures", "eventId", "depth"] : ["signatures", "eventId"],
  );
  return canonicalize(r);
}

/** `"$"` and base64url SHA-256 of the host signing input. */
export function computeEventId(event: HailEvent): EventId {
  return `$${base64url(sha256(signingInput(event, "host")))}` as EventId;
}

/** Fields of a new event. */
export interface NewEvent {
  type: string;
  conversation: ConversationId;
  sender: PrincipalId;
  onBehalfOf?: PrincipalId | undefined;
  originTs: number;
  content: JsonObject;
  chain?: Chain | undefined;
}

/** A new unsigned event with the fields in the order spec/06 shows them. */
export function buildEvent(fields: NewEvent): HailEvent {
  const ev: HailEvent = {
    type: fields.type,
    conversation: fields.conversation,
    sender: fields.sender,
    originTs: fields.originTs,
    content: clone(fields.content),
  };
  const ordered: HailEvent = {
    type: ev.type,
    conversation: ev.conversation,
    sender: ev.sender,
  } as HailEvent;
  if (fields.onBehalfOf) ordered.onBehalfOf = fields.onBehalfOf;
  ordered.originTs = ev.originTs;
  if (fields.chain) ordered.chain = clone(fields.chain);
  ordered.content = ev.content;
  return ordered;
}

/** Adds `hashes.sha256` and `signatures.origin`. Returns a new object. */
export function sealOrigin(event: HailEvent, key: SigningKey): HailEvent {
  const ev = clone(event);
  delete ev.signatures;
  delete ev.depth;
  delete ev.eventId;
  ev.hashes = { sha256: contentHash(ev) };
  ev.signatures = {
    origin: {
      server: key.server,
      keyId: key.keyId,
      sig: base64url(key.sign(signingInput(ev, "origin"))),
    },
  };
  return ev;
}

/** The host step: adds `depth`, `signatures.host` and `eventId`. Returns a new object. */
export function sequenceEvent(event: HailEvent, depth: number, key: SigningKey): HailEvent {
  const ev = clone(event);
  ev.depth = depth;
  delete ev.eventId;
  const sig = base64url(key.sign(signingInput(ev, "host")));
  ev.signatures = { ...(ev.signatures ?? {}), host: { server: key.server, keyId: key.keyId, sig } };
  ev.eventId = computeEventId(ev);
  return ev;
}

/** True when `hashes.sha256` matches the content. */
export function contentHashMatches(event: HailEvent): boolean {
  return event.hashes?.sha256 === contentHash(event);
}

/** Thrown when an event does not verify. */
export class EventError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EventError";
  }
}

/**
 * Checks one signature of an event against the signer's key document.
 * The origin signature must come from the sender's server and the host
 * signature from the conversation's server.
 */
export function verifyEventSignature(event: HailEvent, role: SigningRole, keys: ServerKeys): void {
  const sig = event.signatures?.[role];
  if (!sig) throw new EventError(`${role} signature is missing`);
  const expected =
    role === "origin" ? serverNameOf(event.sender) : serverNameOf(event.conversation);
  if (sig.server !== expected) throw new EventError(`${role} signature must come from ${expected}`);
  if (keys.serverName !== expected)
    throw new EventError(`key document of ${keys.serverName} cannot check ${expected}`);
  let key: string;
  try {
    key = keyForSignature(keys, sig.keyId, event.originTs);
  } catch (e) {
    throw new EventError((e as KeyError).message);
  }
  let bytes: Uint8Array;
  try {
    bytes = fromBase64url(sig.sig);
  } catch {
    throw new EventError(`${role} signature is not base64url`);
  }
  if (!verifyEd25519(key, signingInput(event, role), bytes))
    throw new EventError(`${role} signature does not verify`);
}

/**
 * Checks a sequenced event: both signatures, and the event ID. With
 * `checkHash` the content hash must also match (it cannot after redaction).
 */
export function verifySequenced(
  event: HailEvent,
  originKeys: ServerKeys,
  hostKeys: ServerKeys,
  checkHash = true,
): void {
  if (typeof event.depth !== "number") throw new EventError("depth is missing");
  if (checkHash && !contentHashMatches(event)) throw new EventError("content hash does not match");
  verifyEventSignature(event, "origin", originKeys);
  verifyEventSignature(event, "host", hostKeys);
  if (event.eventId !== computeEventId(event)) throw new EventError("eventId does not match");
}

/** Reads a string field of the content. */
export function contentString(event: HailEvent, key: string): string | undefined {
  const v = isObject(event.content) ? event.content[key] : undefined;
  return typeof v === "string" ? v : undefined;
}

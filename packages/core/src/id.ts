/**
 * Identifiers of spec/02: server names, handles and the permanent IDs.
 *
 * Every identifier is a branded string: a value of type `PrincipalId` has been
 * checked by `parsePrincipalId` (or minted here) and can be compared as plain
 * octets, as spec/02 rule 3 asks.
 */
import { randomBytes } from "./bytes.ts";

declare const brand: unique symbol;
type Brand<K extends string> = string & { readonly [brand]: K };

/** Server name such as `example.com` or `hail.example.com:8448`. */
export type ServerName = Brand<"ServerName">;
/** Handle such as `@krisamin.assistant:ara.ax`. It can be renamed. */
export type Handle = Brand<"Handle">;
/** Permanent principal ID, `@~<ULID>:<server>`. */
export type PrincipalId = Brand<"PrincipalId">;
/** Conversation ID, `!~<ULID>:<host server>`. */
export type ConversationId = Brand<"ConversationId">;
/** Conversation alias, `#<localpart>:<server>`. */
export type ConversationAlias = Brand<"ConversationAlias">;
/** Event ID, `$` and 43 base64url characters. */
export type EventId = Brand<"EventId">;
/** Task ID, `^~<ULID>:<server>`. */
export type TaskId = Brand<"TaskId">;
/** Grant ID, `%~<ULID>:<server>`. */
export type GrantId = Brand<"GrantId">;
/** Server generated opaque value, `~<ULID>`, used for knock IDs and media IDs. */
export type Opaque = Brand<"Opaque">;
/** Key ID such as `ed25519:2026a`. */
export type KeyId = Brand<"KeyId">;
/** A2A skill ID. */
export type SkillId = Brand<"SkillId">;
/** Scope such as `skill:schedule.find-time` or `com.example.calendar.freebusy:read`. */
export type Scope = Brand<"Scope">;

const SERVER =
  "(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?(?::[0-9]{1,5})?";
const LOCAL = "[a-z0-9._-]{1,64}";
const ULID = "[0-7][0-9A-HJKMNP-TV-Z]{25}";

/** Regular expressions for each identifier kind, equal to the patterns in schemas/v1/common.json. */
export const PATTERNS = {
  serverName: new RegExp(`^${SERVER}$`),
  localpart: new RegExp(`^${LOCAL}$`),
  opaque: new RegExp(`^~${ULID}$`),
  handle: new RegExp(`^@${LOCAL}:${SERVER}$`),
  principalId: new RegExp(`^@~${ULID}:${SERVER}$`),
  conversationId: new RegExp(`^!~${ULID}:${SERVER}$`),
  conversationAlias: new RegExp(`^#${LOCAL}:${SERVER}$`),
  eventId: /^\$[A-Za-z0-9_-]{43}$/,
  taskId: new RegExp(`^\\^~${ULID}:${SERVER}$`),
  grantId: new RegExp(`^%~${ULID}:${SERVER}$`),
  hailUri: new RegExp(
    `^hail:(?:@${LOCAL}:${SERVER}|@~${ULID}:${SERVER}|!~${ULID}:${SERVER}|#${LOCAL}:${SERVER}|//${SERVER}/media/~${ULID})$`,
  ),
  keyId: /^ed25519:[A-Za-z0-9_]{1,32}$/,
  skillId: /^[A-Za-z0-9._-]{1,128}$/,
  scope:
    /^(?:skill:[A-Za-z0-9._-]{1,128}|[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+:(?:read|propose|write|delete|send))$/,
} as const;

/** Identifier kinds that `vectors/identifiers.json` lists. */
export type IdentifierKind = keyof typeof PATTERNS;

/** Thrown when a string is not a valid identifier of the expected kind. */
export class IdentifierError extends Error {
  /** The kind that was expected. */
  readonly kind: IdentifierKind;
  constructor(kind: IdentifierKind, value: string) {
    super(
      `not a valid ${kind}: ${JSON.stringify(value.length > 80 ? `${value.slice(0, 80)}...` : value)}`,
    );
    this.name = "IdentifierError";
    this.kind = kind;
  }
}

const MAX_OCTETS: Partial<Record<IdentifierKind, number>> = {
  serverName: 255,
  handle: 255,
  principalId: 255,
  conversationId: 255,
  conversationAlias: 255,
  taskId: 255,
  grantId: 255,
  hailUri: 512,
  scope: 256,
};

function portOk(server: string): boolean {
  const i = server.indexOf(":");
  if (i < 0) return true;
  const port = Number(server.slice(i + 1));
  return port >= 1 && port <= 65535;
}

/** True when `value` is a valid identifier of `kind` (spec/02 Section 1). */
export function isIdentifier(kind: IdentifierKind, value: unknown): value is string {
  if (typeof value !== "string") return false;
  const max = MAX_OCTETS[kind];
  if (max !== undefined && new TextEncoder().encode(value).length > max) return false;
  if (!PATTERNS[kind].test(value)) return false;
  if (kind === "serverName") return portOk(value);
  if (
    kind === "keyId" ||
    kind === "skillId" ||
    kind === "scope" ||
    kind === "eventId" ||
    kind === "opaque" ||
    kind === "localpart"
  )
    return true;
  if (kind === "hailUri") return true;
  const colon = value.indexOf(":");
  return portOk(value.slice(colon + 1));
}

function parser<T extends string>(kind: IdentifierKind) {
  return (value: string): T => {
    if (!isIdentifier(kind, value)) throw new IdentifierError(kind, value);
    return value as T;
  };
}

/** Checks and brands a server name. */
export const parseServerName = parser<ServerName>("serverName");
/** Checks and brands a handle. */
export const parseHandle = parser<Handle>("handle");
/** Checks and brands a principal ID. */
export const parsePrincipalId = parser<PrincipalId>("principalId");
/** Checks and brands a conversation ID. */
export const parseConversationId = parser<ConversationId>("conversationId");
/** Checks and brands a conversation alias. */
export const parseConversationAlias = parser<ConversationAlias>("conversationAlias");
/** Checks and brands an event ID. */
export const parseEventId = parser<EventId>("eventId");
/** Checks and brands a task ID. */
export const parseTaskId = parser<TaskId>("taskId");
/** Checks and brands a grant ID. */
export const parseGrantId = parser<GrantId>("grantId");
/** Checks and brands an opaque value (knock ID, media ID). */
export const parseOpaque = parser<Opaque>("opaque");
/** Checks and brands a key ID. */
export const parseKeyId = parser<KeyId>("keyId");
/** Checks and brands a skill ID. */
export const parseSkillId = parser<SkillId>("skillId");
/** Checks and brands a scope. */
export const parseScope = parser<Scope>("scope");

/** The server name inside a handle, principal, conversation, alias, task or grant ID. */
export function serverNameOf(
  id: Handle | PrincipalId | ConversationId | ConversationAlias | TaskId | GrantId,
): ServerName {
  return id.slice(id.indexOf(":") + 1) as ServerName;
}

/** Host part of a server name, without the port. */
export function hostOf(server: ServerName): string {
  const i = server.indexOf(":");
  return i < 0 ? server : server.slice(0, i);
}

/** Port of a server name, or `undefined` when it carries none. */
export function portOf(server: ServerName): number | undefined {
  const i = server.indexOf(":");
  return i < 0 ? undefined : Number(server.slice(i + 1));
}

/** Builds a handle from a localpart and a server name. */
export function makeHandle(localpart: string, server: ServerName): Handle {
  return parseHandle(`@${localpart}:${server}`);
}

/** The localpart of a handle. */
export function localpartOf(handle: Handle): string {
  return handle.slice(1, handle.indexOf(":"));
}

/** The skill named by a `skill:` scope, or `undefined` for a resource scope. */
export function skillOfScope(scope: Scope | string): SkillId | undefined {
  return scope.startsWith("skill:") ? (scope.slice(6) as SkillId) : undefined;
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/**
 * A ULID (upper case Crockford base32): 48 bits of milliseconds then 80
 * random bits from Web Crypto. The first character stays within 0 to 7.
 */
export function ulid(nowMs: number, random: Uint8Array = randomBytes(10)): string {
  if (!Number.isInteger(nowMs) || nowMs < 0 || nowMs >= 2 ** 48)
    throw new RangeError("ulid: time out of range");
  if (random.length !== 10) throw new RangeError("ulid: need 10 random bytes");
  let time = "";
  let t = nowMs;
  for (let i = 0; i < 10; i++) {
    time = CROCKFORD.charAt(t % 32) + time;
    t = Math.floor(t / 32);
  }
  let bits = 0n;
  for (const b of random) bits = (bits << 8n) | BigInt(b);
  let rand = "";
  for (let i = 0; i < 16; i++) {
    rand = CROCKFORD.charAt(Number(bits & 31n)) + rand;
    bits >>= 5n;
  }
  return time + rand;
}

/** A new opaque value `~<ULID>`. */
export function newOpaque(nowMs: number): Opaque {
  return `~${ulid(nowMs)}` as Opaque;
}
/** A new principal ID on `server`. */
export function newPrincipalId(server: ServerName, nowMs: number): PrincipalId {
  return `@~${ulid(nowMs)}:${server}` as PrincipalId;
}
/** A new conversation ID hosted by `server`. */
export function newConversationId(server: ServerName, nowMs: number): ConversationId {
  return `!~${ulid(nowMs)}:${server}` as ConversationId;
}
/** A new task ID minted by `server`. */
export function newTaskId(server: ServerName, nowMs: number): TaskId {
  return `^~${ulid(nowMs)}:${server}` as TaskId;
}
/** A new grant ID issued by `server`. */
export function newGrantId(server: ServerName, nowMs: number): GrantId {
  return `%~${ulid(nowMs)}:${server}` as GrantId;
}

/** What a `hail:` URI names. */
export type HailUri =
  | { kind: "handle"; id: Handle }
  | { kind: "principalId"; id: PrincipalId }
  | { kind: "conversationId"; id: ConversationId }
  | { kind: "conversationAlias"; id: ConversationAlias }
  | { kind: "media"; server: ServerName; mediaId: Opaque };

/** Parses a `hail:` URI (spec/02 Section 4). */
export function parseHailUri(uri: string): HailUri {
  if (!isIdentifier("hailUri", uri)) throw new IdentifierError("hailUri", uri);
  const rest = uri.slice(5);
  if (rest.startsWith("//")) {
    const slash = rest.indexOf("/media/");
    return {
      kind: "media",
      server: rest.slice(2, slash) as ServerName,
      mediaId: rest.slice(slash + 7) as Opaque,
    };
  }
  if (rest.startsWith("@~")) return { kind: "principalId", id: rest as PrincipalId };
  if (rest.startsWith("@")) return { kind: "handle", id: rest as Handle };
  if (rest.startsWith("!")) return { kind: "conversationId", id: rest as ConversationId };
  return { kind: "conversationAlias", id: rest as ConversationAlias };
}

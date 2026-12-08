/**
 * Storage of a homeserver. `Store` is the seam an embedding server
 * implements on its database; `MemoryStore` keeps everything in memory.
 */
import type {
  ContactPolicy,
  ConversationId,
  EventId,
  Grant,
  GrantId,
  HailEvent,
  Handle,
  Knock,
  KnockAnswer,
  KnockState,
  Membership,
  Opaque,
  PrincipalId,
  PrincipalKind,
  Scope,
  ServerName,
  SkillId,
  TaskId,
  TaskState,
  TransactionResult,
} from "@hailprotocol/core";

/** A skill an agent offers, as listed in its card. */
export interface SkillDef {
  id: SkillId;
  name: string;
  description: string;
  tags: string[];
}

/** What a block covers. */
export type BlockTarget = { principal: PrincipalId } | { server: ServerName };

/** A local principal. */
export interface Principal {
  id: PrincipalId;
  handle: Handle;
  kind: PrincipalKind;
  /** Owner, for agents. */
  owner?: PrincipalId;
  name: string;
  contactPolicy: ContactPolicy;
  publicSkills: SkillId[];
  skills: SkillDef[];
  contacts: PrincipalId[];
  blocks: BlockTarget[];
  /** Servers this principal reached out to; they may see it even under `owner`. */
  contacted: ServerName[];
}

/** A received knock and its answer. */
export interface KnockRecord {
  id: Opaque;
  origin: ServerName;
  knock: Knock;
  receivedTs: number;
  state: KnockState;
  answer?: KnockAnswer;
  grantId?: GrantId;
  grantedScopes?: Scope[];
  conversation?: ConversationId;
  /** Declined because of a block; never shown in the owner's inbox. */
  silentlyDeclined: boolean;
}

/** A grant issued here, with its use. */
export interface GrantRecord {
  grant: Grant;
  /** From `acceptOnce`. */
  once: boolean;
  used: boolean;
  /** When tasks under this grant started, for `maxTasksPerDay`. */
  taskTimes: number[];
}

/** A task as the host and the participants track it. */
export interface TaskRecord {
  id: TaskId;
  requester: PrincipalId;
  performer: PrincipalId;
  skill: SkillId;
  grantId?: GrantId;
  state: TaskState;
  request: HailEvent;
}

/** A hosted conversation or a participant copy. */
export interface Conversation {
  id: ConversationId;
  /** Events by depth, with no gaps. */
  events: HailEvent[];
  tasks: Record<string, TaskRecord>;
}

/** An empty conversation. */
export function newConversation(id: ConversationId): Conversation {
  return { id, events: [], tasks: {} };
}

/** Depth the next event gets. */
export function nextDepth(conv: Conversation): number {
  return conv.events.length;
}

/** Latest membership of every principal. */
export function membersOf(conv: Conversation): Map<PrincipalId, Membership> {
  const out = new Map<PrincipalId, Membership>();
  for (const ev of conv.events) {
    if (ev.type !== "hail.member") continue;
    const p = ev.content.principal;
    const m = ev.content.membership;
    if (typeof p === "string" && typeof m === "string") out.set(p as PrincipalId, m as Membership);
  }
  return out;
}

/** Kind from `hail.conversation.create`, if it is known. */
export function kindOf(conv: Conversation): string | undefined {
  const create = conv.events.find((e) => e.type === "hail.conversation.create");
  const kind = create?.content.kind;
  return typeof kind === "string" ? kind : undefined;
}

/** True when `p` has joined and not left. */
export function isJoined(conv: Conversation, p: PrincipalId): boolean {
  return membersOf(conv).get(p) === "join";
}

/** True when `p` is invited and has not joined yet. */
export function isInvited(conv: Conversation, p: PrincipalId): boolean {
  return membersOf(conv).get(p) === "invite";
}

/** `historyVisibility` of the latest config, `shared` by default. */
export function historyVisibility(conv: Conversation): string {
  let v = "shared";
  for (const ev of conv.events) {
    if (ev.type === "hail.conversation.config" && typeof ev.content.historyVisibility === "string")
      v = ev.content.historyVisibility;
  }
  return v;
}

/** True when the conversation holds the event. */
export function hasEvent(conv: Conversation, id: EventId): boolean {
  return conv.events.some((e) => e.eventId === id);
}

/** Storage used by a homeserver. Every method may be asynchronous. */
export interface Store {
  principal(id: PrincipalId): Promise<Principal | undefined>;
  principalByHandle(handle: Handle): Promise<Principal | undefined>;
  putPrincipal(p: Principal): Promise<void>;
  knock(id: Opaque): Promise<KnockRecord | undefined>;
  knocks(): Promise<KnockRecord[]>;
  putKnock(k: KnockRecord): Promise<void>;
  grant(id: GrantId): Promise<GrantRecord | undefined>;
  grantsForAgent(agent: PrincipalId): Promise<GrantRecord[]>;
  putGrant(g: GrantRecord): Promise<void>;
  conversation(id: ConversationId): Promise<Conversation | undefined>;
  conversationIds(): Promise<ConversationId[]>;
  putConversation(c: Conversation): Promise<void>;
  /** Stored answer of a transaction, by origin and `txnId`. */
  transaction(origin: ServerName, txnId: string): Promise<TransactionResult | undefined>;
  putTransaction(origin: ServerName, txnId: string, result: TransactionResult): Promise<void>;
}

/** A `Store` in memory. Values are copied in and out, as a database would. */
export class MemoryStore implements Store {
  readonly #principals = new Map<string, Principal>();
  readonly #knocks = new Map<string, KnockRecord>();
  readonly #grants = new Map<string, GrantRecord>();
  readonly #conversations = new Map<string, Conversation>();
  readonly #transactions = new Map<string, TransactionResult>();

  async principal(id: PrincipalId) {
    return copy(this.#principals.get(id));
  }
  async principalByHandle(handle: Handle) {
    for (const p of this.#principals.values()) if (p.handle === handle) return copy(p);
    return undefined;
  }
  async putPrincipal(p: Principal) {
    this.#principals.set(p.id, structuredClone(p));
  }
  async knock(id: Opaque) {
    return copy(this.#knocks.get(id));
  }
  async knocks() {
    return [...this.#knocks.values()].map((k) => structuredClone(k));
  }
  async putKnock(k: KnockRecord) {
    this.#knocks.set(k.id, structuredClone(k));
  }
  async grant(id: GrantId) {
    return copy(this.#grants.get(id));
  }
  async grantsForAgent(agent: PrincipalId) {
    return [...this.#grants.values()]
      .filter((g) => g.grant.agent === agent)
      .map((g) => structuredClone(g));
  }
  async putGrant(g: GrantRecord) {
    this.#grants.set(g.grant.grantId, structuredClone(g));
  }
  async conversation(id: ConversationId) {
    return copy(this.#conversations.get(id));
  }
  async conversationIds() {
    return [...this.#conversations.keys()] as ConversationId[];
  }
  async putConversation(c: Conversation) {
    this.#conversations.set(c.id, structuredClone(c));
  }
  async transaction(origin: ServerName, txnId: string) {
    return copy(this.#transactions.get(`${origin} ${txnId}`));
  }
  async putTransaction(origin: ServerName, txnId: string, result: TransactionResult) {
    this.#transactions.set(`${origin} ${txnId}`, structuredClone(result));
  }
}

function copy<T>(v: T | undefined): T | undefined {
  return v === undefined ? undefined : structuredClone(v);
}

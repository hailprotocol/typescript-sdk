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

/** A task waiting in `TASK_STATE_AUTH_REQUIRED` for its owner (spec/07 Section 4, rule 6). */
export interface ApprovalRecord {
  taskId: TaskId;
  conversation: ConversationId;
  /** When the wait runs out: the request's `deadlineTs`, or 7 days after it started. */
  untilTs: number;
}

/** Thrown by `Store.appendEvents` when another writer got to the depth first. */
export class StoreConflict extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StoreConflict";
  }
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
  /** A conversation with its events and tasks, or undefined. */
  conversation(id: ConversationId): Promise<Conversation | undefined>;
  conversationIds(): Promise<ConversationId[]>;
  /**
   * Appends sequenced events to a conversation, creating it when `fromDepth`
   * is 0. `fromDepth` is the depth of the first event. The store MUST refuse
   * with `StoreConflict` when the conversation does not end just before
   * `fromDepth`, so that two writers never put two events at one depth.
   */
  appendEvents(id: ConversationId, events: HailEvent[], fromDepth: number): Promise<void>;
  /** Events from depth `from`, at most `limit`, in order. */
  events(id: ConversationId, from: number, limit: number): Promise<HailEvent[]>;
  /** Inserts or replaces one task of a conversation. */
  putTask(conversation: ConversationId, task: TaskRecord): Promise<void>;
  /** A task waiting for owner approval. */
  approval(taskId: TaskId): Promise<ApprovalRecord | undefined>;
  /** Every task waiting for owner approval. */
  approvals(): Promise<ApprovalRecord[]>;
  putApproval(a: ApprovalRecord): Promise<void>;
  deleteApproval(taskId: TaskId): Promise<void>;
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
  readonly #approvals = new Map<string, ApprovalRecord>();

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
  async appendEvents(id: ConversationId, events: HailEvent[], fromDepth: number) {
    const c = this.#conversations.get(id) ?? (fromDepth === 0 ? newConversation(id) : undefined);
    if (!c) throw new StoreConflict(`conversation ${id} does not exist`);
    if (nextDepth(c) !== fromDepth)
      throw new StoreConflict(`conversation ${id} ends at ${nextDepth(c)}, not ${fromDepth}`);
    for (const ev of events) c.events.push(structuredClone(ev));
    this.#conversations.set(id, c);
  }
  async events(id: ConversationId, from: number, limit: number) {
    const c = this.#conversations.get(id);
    return c ? c.events.slice(from, from + limit).map((e) => structuredClone(e)) : [];
  }
  async putTask(conversation: ConversationId, task: TaskRecord) {
    const c = this.#conversations.get(conversation);
    if (!c) throw new StoreConflict(`conversation ${conversation} does not exist`);
    c.tasks[task.id] = structuredClone(task);
  }
  async approval(taskId: TaskId) {
    return copy(this.#approvals.get(taskId));
  }
  async approvals() {
    return [...this.#approvals.values()].map((a) => structuredClone(a));
  }
  async putApproval(a: ApprovalRecord) {
    this.#approvals.set(a.taskId, structuredClone(a));
  }
  async deleteApproval(taskId: TaskId) {
    this.#approvals.delete(taskId);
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

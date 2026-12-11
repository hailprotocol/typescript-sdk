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

/**
 * A local principal. `handle` and `handleChangedTs` change only through
 * `Store.renameHandle`; `Store.putPrincipal` keeps the stored ones.
 */
export interface Principal {
  id: PrincipalId;
  handle: Handle;
  /** When `handle` was given, as `changedTs` of the handle update (spec/09 Section 6). */
  handleChangedTs: number;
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

/** An old handle, reserved for 90 days after a rename (spec/02 Section 3). */
export interface MovedHandle {
  handle: Handle;
  principal: PrincipalId;
  /** End of the reservation. */
  untilTs: number;
}

/** One rename, as `Store.renameHandle` applies it. */
export interface HandleRename {
  principal: PrincipalId;
  handle: Handle;
  previousHandle: Handle;
  changedTs: number;
  /** End of the reservation of `previousHandle`. */
  movedUntilTs: number;
}

/**
 * The handle shown for a principal of another server, with the time it
 * changed (spec/02 Section 3, rule 8). Keyed by the principal ID.
 */
export interface PeerHandle {
  principal: PrincipalId;
  handle: Handle;
  changedTs: number;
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

/** The pair of a `direct` conversation: its creator and the principal it invited (spec/06 Section 1.1). */
export function pairOf(conv: Conversation): [PrincipalId, PrincipalId] | undefined {
  const create = conv.events.find((e) => e.type === "hail.conversation.create");
  if (create?.content.kind !== "direct") return undefined;
  const creator = create.content.creator;
  if (typeof creator !== "string") return undefined;
  const invite = conv.events.find(
    (e) =>
      e.type === "hail.member" &&
      e.content.membership === "invite" &&
      typeof e.content.principal === "string" &&
      e.content.principal !== creator,
  );
  if (!invite) return undefined;
  return [creator as PrincipalId, invite.content.principal as PrincipalId];
}

/** The `hail.conversation.tombstone` of a conversation, if it has one. */
export function tombstoneOf(conv: Conversation): HailEvent | undefined {
  return conv.events.find((e) => e.type === "hail.conversation.tombstone");
}

/** The conversation this one was merged into (spec/06 Section 1.1, rule 4), if it was. */
export function mergedInto(conv: Conversation): ConversationId | undefined {
  const t = tombstoneOf(conv);
  if (t?.content.reason !== "merged" || typeof t.content.successor !== "string") return undefined;
  return t.content.successor as ConversationId;
}

/** True for a `direct` conversation without a tombstone. */
export function isLiveDirect(conv: Conversation): boolean {
  return kindOf(conv) === "direct" && tombstoneOf(conv) === undefined;
}

/** `originTs` of `hail.conversation.create`, the first key of the survivor order. */
export function createdTs(conv: Conversation): number {
  const create = conv.events.find((e) => e.type === "hail.conversation.create");
  return create?.originTs ?? Number.MAX_SAFE_INTEGER;
}

/**
 * The survivor of two `direct` conversations of one pair: the earlier
 * `hail.conversation.create`, then the smaller conversation ID as bytes.
 */
export function survivorOrder(a: Conversation, b: Conversation): number {
  const t = createdTs(a) - createdTs(b);
  if (t !== 0) return t;
  return Buffer.compare(Buffer.from(a.id, "utf8"), Buffer.from(b.id, "utf8"));
}

/**
 * A merge this server hosts the losing side of. `waiting` while a task in
 * `conversation` has not ended; `done` once the tombstone is stored.
 */
export interface MergeRecord {
  conversation: ConversationId;
  successor: ConversationId;
  state: "waiting" | "done";
  sinceTs: number;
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
  /** The local principal that has `handle` now. Old handles are in `movedHandle`. */
  principalByHandle(handle: Handle): Promise<Principal | undefined>;
  /**
   * Inserts a new principal, or updates an existing one. For an existing
   * principal the store MUST keep its stored `handle` and `handleChangedTs`,
   * so that a write based on an older read cannot undo a rename.
   */
  putPrincipal(p: Principal): Promise<void>;
  /**
   * Applies a rename at once: the principal gets `handle` and `changedTs`,
   * `previousHandle` is reserved until `movedUntilTs`, and a reservation of
   * `handle` held by the same principal ends. The homeserver has checked that
   * no other principal holds `handle`.
   */
  renameHandle(rename: HandleRename): Promise<void>;
  /** The reservation of an old handle, expired or not. */
  movedHandle(handle: Handle): Promise<MovedHandle | undefined>;
  /** The handle shown for a principal of another server. */
  peerHandle(principal: PrincipalId): Promise<PeerHandle | undefined>;
  putPeerHandle(p: PeerHandle): Promise<void>;
  knock(id: Opaque): Promise<KnockRecord | undefined>;
  knocks(): Promise<KnockRecord[]>;
  putKnock(k: KnockRecord): Promise<void>;
  grant(id: GrantId): Promise<GrantRecord | undefined>;
  grantsForAgent(agent: PrincipalId): Promise<GrantRecord[]>;
  /** Grants where `principal` is the issuer, the grantee or the agent. */
  grantsOf(principal: PrincipalId): Promise<GrantRecord[]>;
  putGrant(g: GrantRecord): Promise<void>;
  /** A conversation with its events and tasks, or undefined. */
  conversation(id: ConversationId): Promise<Conversation | undefined>;
  conversationIds(): Promise<ConversationId[]>;
  /**
   * Every `direct` conversation, hosted or held, whose pair is `a` and `b` in
   * either order, live or not. The homeserver reads each and checks it, so a
   * store may return more than that but never less (spec/06 Section 1.1).
   */
  directsOf(a: PrincipalId, b: PrincipalId): Promise<ConversationId[]>;
  /** The merge record of a hosted conversation that loses a merge. */
  merge(conversation: ConversationId): Promise<MergeRecord | undefined>;
  /** Every merge record, for `Homeserver.retryMerges`. */
  merges(): Promise<MergeRecord[]>;
  putMerge(m: MergeRecord): Promise<void>;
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
  readonly #moved = new Map<string, MovedHandle>();
  readonly #peers = new Map<string, PeerHandle>();
  readonly #merges = new Map<string, MergeRecord>();

  async principal(id: PrincipalId) {
    return copy(this.#principals.get(id));
  }
  async principalByHandle(handle: Handle) {
    for (const p of this.#principals.values()) if (p.handle === handle) return copy(p);
    return undefined;
  }
  async putPrincipal(p: Principal) {
    const stored = this.#principals.get(p.id);
    const next = structuredClone(p);
    if (stored) {
      next.handle = stored.handle;
      next.handleChangedTs = stored.handleChangedTs;
    }
    this.#principals.set(p.id, next);
  }
  async renameHandle(r: HandleRename) {
    const p = this.#principals.get(r.principal);
    if (!p) throw new Error(`principal ${r.principal} does not exist`);
    p.handle = r.handle;
    p.handleChangedTs = r.changedTs;
    if (this.#moved.get(r.handle)?.principal === r.principal) this.#moved.delete(r.handle);
    this.#moved.set(r.previousHandle, {
      handle: r.previousHandle,
      principal: r.principal,
      untilTs: r.movedUntilTs,
    });
  }
  async movedHandle(handle: Handle) {
    return copy(this.#moved.get(handle));
  }
  async peerHandle(principal: PrincipalId) {
    return copy(this.#peers.get(principal));
  }
  async putPeerHandle(p: PeerHandle) {
    this.#peers.set(p.principal, structuredClone(p));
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
  async grantsOf(principal: PrincipalId) {
    return [...this.#grants.values()]
      .filter(
        (g) =>
          g.grant.issuer === principal ||
          g.grant.grantee === principal ||
          g.grant.agent === principal,
      )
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
  async directsOf(a: PrincipalId, b: PrincipalId) {
    const out: ConversationId[] = [];
    for (const c of this.#conversations.values()) {
      const pair = pairOf(c);
      if (pair && ((pair[0] === a && pair[1] === b) || (pair[0] === b && pair[1] === a)))
        out.push(c.id);
    }
    return out;
  }
  async merge(conversation: ConversationId) {
    return copy(this.#merges.get(conversation));
  }
  async merges() {
    return [...this.#merges.values()].map((m) => structuredClone(m));
  }
  async putMerge(m: MergeRecord) {
    this.#merges.set(m.conversation, structuredClone(m));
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

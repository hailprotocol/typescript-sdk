/**
 * The homeserver: identity, access control in the order of spec/08
 * Section 1, conversation hosting with the second signature, knocks, grants,
 * budgets and the owner actions that answer them.
 */

import {
  type Clock,
  type Discovery,
  type Dns,
  encodePath,
  HailClient,
  type Http,
  systemClock,
} from "@hailprotocol/client";
import {
  type AgentCard,
  type Approval,
  type AuthReason,
  type Budget,
  buildEvent,
  buildServerKeys,
  type Chain,
  CONVERSATION_VERSION,
  type Constraints,
  type ContactPolicy,
  type ConversationEvents,
  type ConversationId,
  type ConversationState,
  type CoreErrorCode,
  cardExtension,
  chainProblem,
  checkSchema,
  contentHashMatches,
  DAY_MS,
  describeIssues,
  type EventId,
  EXTENSION_URI,
  FEDERATION_PREFIX,
  type Grant,
  type GrantId,
  HailError,
  type HailEvent,
  type HailParams,
  type Handle,
  type HandleUpdate,
  hailError,
  isIdentifier,
  isTerminal,
  type JsonObject,
  type Knock,
  type KnockAnswer,
  type KnockStatus,
  makeHandle,
  newConversationId,
  newGrantId,
  newOpaque,
  newPrincipalId,
  newTaskId,
  notFound,
  type OldVerifyKey,
  type Opaque,
  type Part,
  type PrincipalId,
  type PrincipalKind,
  parseServerName,
  type Resolve,
  type Scope,
  type ServerInfo,
  type ServerKeys,
  type ServerName,
  type SigningKey,
  type SkillId,
  SPEC_VERSION,
  sealOrigin,
  sequenceEvent,
  serverNameOf,
  signCard,
  skillOfScope,
  type TaskId,
  type TaskRequest,
  type TaskState,
  type TaskStatus,
  type Transaction,
  type TransactionResult,
  verifyEventSignature,
  verifySequenced,
  WEEK_MS,
} from "@hailprotocol/core";
import {
  MemoryNonceStore,
  type NonceStore,
  SignatureError,
  verifyRequest,
} from "@hailprotocol/signature";
import {
  type Agent,
  isAccepted,
  type TaskAccepted,
  type TaskInput,
  type TaskOutput,
} from "./agent.ts";
import {
  type BlockTarget,
  type Conversation,
  type GrantRecord,
  type HandleRename,
  hasEvent,
  historyVisibility,
  isInvited,
  isJoined,
  isLiveDirect,
  type KnockRecord,
  kindOf,
  type MergeRecord,
  membersOf,
  mergedInto,
  newConversation,
  nextDepth,
  type Principal,
  pairOf,
  type SkillDef,
  type Store,
  survivorOrder,
  type TaskRecord,
  tombstoneOf,
} from "./store.ts";

/** Number of each check in spec/05 Section 3.1, for error messages. */
const STEP_NUMBER = {
  input: 1,
  keyid: 2,
  destination: 3,
  time: 4,
  replay: 5,
  digest: 6,
  key: 7,
  signature: 8,
} as const;

/** Automatic turns per conversation (spec/08 Section 6). */
export const MAX_TURNS = 30;
/** Knocks per day for one pair of `from` and `to`. */
export const KNOCKS_PER_PAIR_PER_DAY = 3;
/** Knocks per day from one origin server to this server. */
export const KNOCKS_PER_SERVER_PER_DAY = 100;

/** Configuration of a homeserver. */
export interface HomeserverConfig {
  /** Server name used in identifiers, such as `example.com`. */
  serverName: string;
  /** Host (and port) that serves the federation API, such as `hail.example.com`. */
  apiHost: string;
  /** Current signing key. */
  key: SigningKey;
  /** Retired keys and their `expiredTs`. */
  oldKeys?: { key: SigningKey; expiredTs: number }[];
  /** Software name and version for `GET server`. */
  software?: { name: string; version: string };
  /** Servers the operator lists as one organization. */
  organization?: string[];
  /** Operator deny list (step 1). */
  deny?: string[];
  /** Federation switch (step 1). Default true. */
  federation?: boolean;
}

/** Network and storage of a homeserver. */
export interface HomeserverDeps {
  store: Store;
  http: Http;
  /** Needed when `discovery` is absent. */
  dns?: Dns;
  discovery?: Discovery;
  clock?: Clock;
  nonces?: NonceStore;
  /** Operator exception for testing (spec/04 rule 3). */
  allowNonPublic?: Iterable<string>;
  /**
   * Runs `fn` while no other writer touches `conversation`. Every read and
   * write that sequences or stores events of that conversation happens inside.
   * Servers with several processes take a database lock here (for example a
   * row lock in the transaction that `fn` writes in). Default: one lock in
   * this process.
   */
  lock?: ConversationLock;
  /**
   * Hands over events for another server. Called inside `lock`, right after
   * the events were stored, once per participant server; put the delivery in
   * an outbox in the same transaction and return without waiting for the
   * network. A worker later calls `Homeserver.deliverNow` and retries with
   * the same `txnId` (spec/06 Section 4). Default: the homeserver sends right
   * after the lock and only records failures.
   */
  deliver?: (delivery: Delivery) => Promise<void>;
  /**
   * Hands over one handle update for another server (spec/09 Section 6).
   * Called right after `Store.renameHandle`, once per server that holds the
   * principal; put it in the outbox in the same transaction as the rename and
   * return without waiting for the network. A worker later calls
   * `Homeserver.deliverHandleNow` and retries. Default: the homeserver sends
   * right away and only records failures.
   */
  deliverHandle?: (server: ServerName, update: HandleUpdate) => Promise<void>;
  /**
   * Told when a `direct` conversation was merged into `successor` (spec/06
   * Section 1.1): on the host right after it stored the merge tombstone, and
   * on a participant right after it stored the tombstone it received. Called
   * inside `lock` of `merged`, so in the same transaction as the tombstone
   * when `lock` opens one. Move what the server keeps about `merged` (views,
   * links, unread marks) to `successor` here. The signed events stay as they
   * are.
   */
  onMerged?: (merged: ConversationId, successor: ConversationId) => Promise<void>;
}

/** What `Homeserver.mergeDirects` did for one pair. */
export interface MergeResult {
  /** The live `direct` conversation of the pair, if there is one. */
  survivor?: ConversationId;
  /** Conversations this server tombstoned now. */
  merged: ConversationId[];
  /** Conversations this server hosts that wait for a task to end. */
  waiting: ConversationId[];
}

/** The lock that `HomeserverDeps.lock` provides. */
export type ConversationLock = <T>(
  conversation: ConversationId,
  fn: () => Promise<T>,
) => Promise<T>;

/** One transaction for one server, as `HomeserverDeps.deliver` receives it. */
export interface Delivery {
  server: ServerName;
  /** Keep it for every retry, so the receiver answers a repeat from its stored result. */
  txnId: Opaque;
  transaction: Transaction;
}

/** How long an old handle stays reserved after a rename (spec/02 Section 3). */
export const MOVED_HANDLE_MS = 90 * 24 * 60 * 60 * 1000;

/** How far ahead of this clock a handle update may be (spec/09 Section 6). */
export const HANDLE_CLOCK_SKEW_MS = 60 * 1000;

/** How long a task waits for owner approval when the request sets no deadline (spec/07 Section 4, rule 6). */
export const APPROVAL_WAIT_MS = 7 * 24 * 60 * 60 * 1000;

/** The five owner answers of spec/08 Section 3. */
export type OwnerAnswerKind = "accept" | "acceptModified" | "acceptOnce" | "decline" | "block";

/** How an owner answers a knock. */
export interface OwnerAnswer {
  kind: OwnerAnswerKind;
  /** Scopes to grant; the requested ones when absent. */
  scopes?: Scope[];
  /** Approval mode of every granted scope. Default `auto`. */
  approval?: Approval;
  constraints?: Constraints;
}

type After =
  | { fanOut: ConversationId; events: HailEvent[] }
  | { runTask: ConversationId; task: TaskId }
  | { merge: ConversationId }
  | { performHere: ConversationId; task: TaskId };

/** A small FIFO lock: sequencing a conversation must not interleave. */
class Lock {
  #tail: Promise<void> = Promise.resolve();
  async run<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.#tail;
    let release!: () => void;
    this.#tail = new Promise((r) => {
      release = r;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

function approvalOf(grant: Grant, skill: SkillId): Approval {
  return grant.scopes.find((s) => skillOfScope(s.scope) === skill)?.approval ?? "auto";
}

function forbidden(message: string): HailError {
  return hailError("HAIL_FORBIDDEN", message);
}

function badEvent(message: string): HailError {
  return hailError("HAIL_BAD_EVENT", message);
}

/** Turns anything thrown below into a `HailError` body for a wire answer. */
export function asHailError(e: unknown, code: CoreErrorCode = "HAIL_BAD_EVENT"): HailError {
  if (e instanceof HailError) return e;
  return hailError(code, (e as Error)?.message ?? String(e));
}

const text = (t: string): Part => ({ text: t });

/** A Hail homeserver. */
export class Homeserver {
  readonly config: Required<Omit<HomeserverConfig, "serverName">> & { serverName: ServerName };
  readonly store: Store;
  readonly client: HailClient;
  readonly #clock: Clock;
  readonly #nonces: NonceStore;
  readonly #seq = new Lock();
  readonly #lockDep: ConversationLock | undefined;
  readonly #deliver: ((delivery: Delivery) => Promise<void>) | undefined;
  readonly #deliverHandle:
    | ((server: ServerName, update: HandleUpdate) => Promise<void>)
    | undefined;
  readonly #onMerged:
    | ((merged: ConversationId, successor: ConversationId) => Promise<void>)
    | undefined;
  readonly #agents = new Map<string, Agent>();
  readonly #owners = new Map<string, PrincipalId | undefined>();
  readonly #failures: string[] = [];

  constructor(config: HomeserverConfig, deps: HomeserverDeps) {
    const serverName = parseServerName(config.serverName);
    if (config.key.server !== serverName)
      throw new TypeError("the signing key belongs to another server");
    this.config = {
      serverName,
      apiHost: config.apiHost,
      key: config.key,
      oldKeys: config.oldKeys ?? [],
      software: config.software ?? { name: "hailprotocol-typescript", version: "0.2.0" },
      organization: config.organization ?? [],
      deny: config.deny ?? [],
      federation: config.federation ?? true,
    };
    this.store = deps.store;
    this.#clock = deps.clock ?? systemClock;
    this.#nonces = deps.nonces ?? new MemoryNonceStore();
    this.#lockDep = deps.lock;
    this.#deliver = deps.deliver;
    this.#deliverHandle = deps.deliverHandle;
    this.#onMerged = deps.onMerged;
    this.client = new HailClient({
      key: config.key,
      http: deps.http,
      clock: this.#clock,
      ...(deps.discovery ? { discovery: deps.discovery } : {}),
      ...(deps.dns ? { dns: deps.dns } : {}),
      ...(deps.allowNonPublic ? { allowNonPublic: deps.allowNonPublic } : {}),
    });
  }

  /** Server name. */
  get serverName(): ServerName {
    return this.config.serverName;
  }

  /** Deliveries to other servers and local task runs that failed (no retry queue here). */
  deliveryFailures(): string[] {
    return [...this.#failures];
  }

  #now(): number {
    return this.#clock.nowMs();
  }

  #isLocal(p: PrincipalId): boolean {
    return serverNameOf(p) === this.serverName;
  }

  // Identity ---------------------------------------------------------------

  /** The key document, valid for 7 days from now. */
  keysDocument(): ServerKeys {
    const old: Record<string, OldVerifyKey> = {};
    for (const o of this.config.oldKeys)
      old[o.key.keyId] = { key: o.key.publicB64, expiredTs: o.expiredTs };
    return buildServerKeys([this.config.key], old, this.#now() + WEEK_MS);
  }

  /** `GET server`. */
  serverInfo(): ServerInfo {
    return {
      serverName: this.serverName,
      software: { ...this.config.software },
      specVersions: [SPEC_VERSION],
      conversationVersions: [CONVERSATION_VERSION],
      extensions: [EXTENSION_URI],
      ...(this.config.organization.length > 0
        ? { organization: this.config.organization.map((s) => parseServerName(s)) }
        : {}),
    };
  }

  async #keysOf(server: ServerName): Promise<ServerKeys> {
    return server === this.serverName ? this.keysDocument() : this.client.keys(server);
  }

  /**
   * Steps 1 and 2 (request part) for an incoming request. `host` is the
   * `Host` the client used and `pathAndQuery` the original path, before any
   * router stripped a prefix. Returns the origin or throws `HailError`.
   */
  async authenticate(
    method: string,
    host: string,
    pathAndQuery: string,
    headers: { get(name: string): string | null | undefined },
    body: Uint8Array,
  ): Promise<ServerName> {
    const origin = headers.get("hail-origin") ?? undefined;
    // Step 1: server ACL.
    if (!this.config.federation || (origin !== undefined && this.config.deny.includes(origin))) {
      throw forbidden("Federation with this server is not allowed");
    }
    // Step 2: request signature, spec/05 Section 3.1.
    const nowS = Math.floor(this.#now() / 1000);
    try {
      return await verifyRequest(
        { method, targetUri: `https://${host}${pathAndQuery}`, body, headers },
        this.serverName,
        nowS,
        this.#nonces,
        (o) => this.#keysOf(o),
      );
    } catch (e) {
      const step = e instanceof SignatureError ? `step ${STEP_NUMBER[e.step]} (${e.step}): ` : "";
      throw hailError("HAIL_UNAUTHORIZED", `${step}${(e as Error).message}`);
    }
  }

  // Principals -------------------------------------------------------------

  async #newPrincipal(
    localpart: string,
    kind: PrincipalKind,
    owner: PrincipalId | undefined,
    name: string,
  ): Promise<PrincipalId> {
    const handle = makeHandle(localpart, this.serverName);
    if (!(await this.#handleFree(handle, undefined)))
      throw hailError("HAIL_BAD_REQUEST", `${handle} is taken or reserved`);
    const id = newPrincipalId(this.serverName, this.#now());
    const p: Principal = {
      id,
      handle,
      handleChangedTs: this.#now(),
      kind,
      name,
      contactPolicy: kind === "agent" ? "owner" : "knock",
      publicSkills: [],
      skills: [],
      contacts: [],
      blocks: [],
      contacted: [],
    };
    if (owner) p.owner = owner;
    await this.store.putPrincipal(p);
    return id;
  }

  /** Creates a person. */
  createPerson(localpart: string, name: string): Promise<PrincipalId> {
    return this.#newPrincipal(localpart, "person", undefined, name);
  }

  /** Creates an agent with contact policy `owner` (spec/08 Section 2). */
  async createAgent(
    localpart: string,
    owner: PrincipalId,
    name: string,
    skills: SkillDef[] = [],
  ): Promise<PrincipalId> {
    const id = await this.#newPrincipal(localpart, "agent", owner, name);
    await this.#update(id, (p) => {
      p.skills = skills;
    });
    return id;
  }

  /** True when no principal but `self` has `handle` or holds its reservation. */
  async #handleFree(handle: Handle, self: PrincipalId | undefined): Promise<boolean> {
    const holder = await this.store.principalByHandle(handle);
    if (holder && holder.id !== self) return false;
    const moved = await this.store.movedHandle(handle);
    return !moved || moved.principal === self || moved.untilTs <= this.#now();
  }

  /**
   * Renames a local principal (spec/02 Section 3): the old handle is reserved
   * for 90 days and every server that holds the principal gets a signed
   * handle update (spec/09 Section 6). Renaming an owner does not rename its
   * agents; rename each of them with its own call. Returns the update.
   */
  async renameHandle(principal: PrincipalId, localpart: string): Promise<HandleUpdate> {
    const p = await this.store.principal(principal);
    if (!p) throw notFound();
    const handle = makeHandle(localpart, this.serverName);
    if (handle === p.handle) throw hailError("HAIL_BAD_REQUEST", "the handle is the same");
    if (!(await this.#handleFree(handle, p.id)))
      throw hailError("HAIL_BAD_REQUEST", `${handle} is taken or reserved`);
    const now = this.#now();
    const rename: HandleRename = {
      principal: p.id,
      handle,
      previousHandle: p.handle,
      changedTs: Math.max(now, p.handleChangedTs + 1),
      movedUntilTs: now + MOVED_HANDLE_MS,
    };
    await this.store.renameHandle(rename);
    this.client.forget(rename.previousHandle);
    const update: HandleUpdate = {
      principalId: p.id,
      handle,
      previousHandle: rename.previousHandle,
      changedTs: rename.changedTs,
    };
    for (const server of await this.peersOf(p.id)) {
      if (this.#deliverHandle) await this.#deliverHandle(server, update);
      else {
        try {
          await this.deliverHandleNow(server, update);
        } catch (e) {
          this.#failures.push(`${server}: ${(e as Error).message}`);
        }
      }
    }
    return update;
  }

  /** Sends one handle update now. Outbox workers call this. */
  deliverHandleNow(server: ServerName, update: HandleUpdate): Promise<void> {
    return this.client.handleUpdate(server, update);
  }

  /**
   * Other servers that hold `principal` by this server's records, sorted: the
   * other side of its grants and knocks, the servers it reached out to, and
   * the servers with a member in a conversation it is a member of.
   */
  async peersOf(principal: PrincipalId): Promise<ServerName[]> {
    const servers = new Set<ServerName>();
    const add = (id: PrincipalId | undefined) => {
      if (id !== undefined && !this.#isLocal(id)) servers.add(serverNameOf(id));
    };
    for (const { grant } of await this.store.grantsOf(principal)) {
      add(grant.issuer);
      add(grant.grantee);
      add(grant.agent);
    }
    for (const { knock } of await this.store.knocks()) {
      if (knock.from === principal || knock.to === principal || knock.onBehalfOf === principal) {
        add(knock.from);
        add(knock.to);
        add(knock.onBehalfOf);
      }
    }
    for (const s of (await this.store.principal(principal))?.contacted ?? [])
      if (s !== this.serverName) servers.add(s);
    for (const id of await this.store.conversationIds()) {
      const conv = await this.store.conversation(id);
      if (!conv || !membersOf(conv).has(principal)) continue;
      if (serverNameOf(id) !== this.serverName) servers.add(serverNameOf(id));
      for (const member of membersOf(conv).keys()) add(member);
    }
    return [...servers].sort();
  }

  /** True when this server keeps anything about a principal of another server. */
  async #holds(principal: PrincipalId): Promise<boolean> {
    if (await this.store.peerHandle(principal)) return true;
    if ((await this.store.grantsOf(principal)).length > 0) return true;
    for (const { knock } of await this.store.knocks())
      if (knock.from === principal || knock.to === principal || knock.onBehalfOf === principal)
        return true;
    for (const id of await this.store.conversationIds()) {
      const conv = await this.store.conversation(id);
      if (conv && membersOf(conv).has(principal)) return true;
    }
    return false;
  }

  /**
   * Keeps `handle` for a principal of another server when it is newer than
   * the one kept (spec/02 Section 3, rule 8). Returns true when it changed.
   */
  async #learnHandle(principal: PrincipalId, handle: Handle, changedTs: number): Promise<boolean> {
    if (this.#isLocal(principal) || serverNameOf(handle) !== serverNameOf(principal)) return false;
    const kept = await this.store.peerHandle(principal);
    if (kept && (kept.changedTs >= changedTs || kept.handle === handle)) return false;
    await this.store.putPeerHandle({ principal, handle, changedTs });
    this.client.forgetPrincipal(principal);
    return true;
  }

  /** The handle shown for a principal: its own for a local one, the kept one for a remote one. */
  async handleOf(principal: PrincipalId): Promise<Handle | undefined> {
    if (this.#isLocal(principal)) return (await this.store.principal(principal))?.handle;
    return (await this.store.peerHandle(principal))?.handle;
  }

  /**
   * Fetches the signed card of a principal of another server and catches up
   * its handle (spec/02 Section 3, rule 8).
   */
  async peerCard(principal: PrincipalId): Promise<{ card: AgentCard; params: HailParams }> {
    const answer = await this.client.card(principal);
    await this.#learnHandle(principal, answer.params.handle, answer.params.handleChangedTs);
    return answer;
  }

  /**
   * Resolves a handle of another server and catches up the handle kept for
   * the principal it names (spec/02 Section 3, rule 8).
   */
  async resolveHandle(handle: Handle): Promise<Resolve> {
    const answer = await this.client.resolve(handle);
    await this.#learnHandle(answer.principalId, answer.handle, answer.handleChangedTs);
    return answer;
  }

  /** `POST principals/{id}/handle` from an authenticated origin (spec/09 Section 6). */
  async receiveHandleUpdate(
    origin: ServerName,
    principal: string,
    body: unknown,
  ): Promise<Record<string, never>> {
    const issues = checkSchema("handle-update", body);
    if (issues.length > 0) throw hailError("HAIL_BAD_REQUEST", describeIssues(issues));
    const update = body as HandleUpdate;
    if (update.principalId !== principal)
      throw hailError("HAIL_BAD_REQUEST", "principalId does not match the path");
    const server = serverNameOf(update.principalId);
    if (server !== origin) throw forbidden("the principal is not on the origin server");
    if (
      serverNameOf(update.handle) !== server ||
      serverNameOf(update.previousHandle) !== server ||
      update.handle === update.previousHandle
    ) {
      throw hailError(
        "HAIL_BAD_REQUEST",
        "handles must be two different handles of the principal's server",
      );
    }
    if (update.changedTs > this.#now() + HANDLE_CLOCK_SKEW_MS)
      throw hailError("HAIL_BAD_REQUEST", "changedTs is in the future");
    if (await this.#holds(update.principalId))
      await this.#learnHandle(update.principalId, update.handle, update.changedTs);
    return {};
  }

  /** Registers the code that performs tasks for a local agent. */
  setAgent(agent: PrincipalId, handler: Agent): void {
    this.#agents.set(agent, handler);
  }

  async #update(id: PrincipalId, f: (p: Principal) => void): Promise<void> {
    const p = await this.store.principal(id);
    if (!p) return;
    f(p);
    await this.store.putPrincipal(p);
  }

  async #requireOwner(owner: PrincipalId, of: PrincipalId): Promise<Principal> {
    const p = await this.store.principal(of);
    if (!p) throw notFound();
    if (p.owner === owner || (p.id === owner && p.owner === undefined)) return p;
    throw forbidden("Only the owner may do this");
  }

  /** Owner action: sets the contact policy and public skills of an agent. */
  async setContactPolicy(
    owner: PrincipalId,
    agent: PrincipalId,
    policy: ContactPolicy,
    publicSkills: SkillId[] = [],
  ): Promise<void> {
    await this.#requireOwner(owner, agent);
    await this.#update(agent, (p) => {
      p.contactPolicy = policy;
      p.publicSkills = publicSkills;
    });
  }

  /** Owner action: marks a contact. */
  async addContact(owner: PrincipalId, of: PrincipalId, contact: PrincipalId): Promise<void> {
    await this.#requireOwner(owner, of);
    await this.#update(of, (p) => {
      p.contacts.push(contact);
    });
  }

  /** Owner action: blocks a principal or a server for `owner` and its agents. */
  async block(owner: PrincipalId, target: BlockTarget): Promise<void> {
    await this.#update(owner, (p) => {
      p.blocks.push(target);
    });
  }

  /** Step 3: has `target` or its owner blocked the sender, its owner or its server? */
  async #isBlocked(
    target: PrincipalId,
    sender: PrincipalId,
    senderOwner: PrincipalId | undefined,
  ): Promise<boolean> {
    const t = await this.store.principal(target);
    if (!t) return false;
    const blocks = [...t.blocks];
    if (t.owner) blocks.push(...((await this.store.principal(t.owner))?.blocks ?? []));
    return blocks.some((b) =>
      "principal" in b
        ? b.principal === sender || b.principal === senderOwner
        : b.server === serverNameOf(sender),
    );
  }

  /** Who may see a local principal. `origin` is undefined for an unsigned request. */
  #visibleTo(p: Principal, origin: ServerName | undefined): boolean {
    const contacted = origin !== undefined && p.contacted.includes(origin);
    switch (p.contactPolicy) {
      case "owner":
        return contacted;
      case "organization":
        return (
          contacted ||
          (origin !== undefined &&
            (origin === this.serverName || this.config.organization.includes(origin)))
        );
      default:
        return true;
    }
  }

  async #noteContact(principal: PrincipalId, server: ServerName): Promise<void> {
    if (server === this.serverName) return;
    await this.#update(principal, (p) => {
      if (!p.contacted.includes(server)) p.contacted.push(server);
    });
  }

  /** The owner of any principal: local from storage, remote from its signed card. */
  async #ownerOf(p: PrincipalId): Promise<PrincipalId | undefined> {
    if (this.#isLocal(p)) return (await this.store.principal(p))?.owner;
    if (this.#owners.has(p)) return this.#owners.get(p);
    const { params } = await this.client.card(p);
    await this.#learnHandle(p, params.handle, params.handleChangedTs);
    const owner = params.kind === "agent" ? params.owner : undefined;
    this.#owners.set(p, owner);
    return owner;
  }

  // Discovery answers -------------------------------------------------------

  /** `GET resolve/{handle}` for a signed caller. */
  async answerResolve(handle: string, origin: ServerName): Promise<Resolve> {
    if (!isIdentifier("handle", handle)) throw notFound();
    const p = await this.store.principalByHandle(handle as Handle);
    if (!p) {
      const moved = await this.store.movedHandle(handle as Handle);
      if (!moved || moved.untilTs <= this.#now()) throw notFound();
      const now = await this.store.principal(moved.principal);
      if (!now || !this.#visibleTo(now, origin)) throw notFound();
      throw new HailError("HAIL_HANDLE_MOVED", `${handle} is now ${now.handle}`, {
        handle: now.handle,
      });
    }
    if (!this.#visibleTo(p, origin)) throw notFound();
    return {
      handle: p.handle,
      handleChangedTs: p.handleChangedTs,
      principalId: p.id,
      kind: p.kind,
      cardUrl: `https://${this.config.apiHost}${FEDERATION_PREFIX}/principals/${encodePath(p.id)}/card`,
    };
  }

  /** The signed Agent Card of a local principal. */
  cardOf(p: Principal): AgentCard {
    const params: Record<string, unknown> = {
      principalId: p.id,
      handle: p.handle,
      handleChangedTs: p.handleChangedTs,
      kind: p.kind,
      contactPolicy: p.contactPolicy,
    };
    if (p.owner) params.owner = p.owner;
    if (p.publicSkills.length > 0) params.publicSkills = p.publicSkills;
    const card: AgentCard = {
      name: p.name,
      description: `${p.name} on ${this.serverName}`,
      supportedInterfaces: [
        {
          url: `https://${this.config.apiHost}/_hail/a2a/v1/${encodePath(p.id)}`,
          protocolBinding: "HTTP+JSON",
          protocolVersion: "1.0",
        },
      ],
      version: "1.0.0",
      capabilities: { streaming: false, extensions: [cardExtension(params as never)] },
      defaultInputModes: ["text/plain"],
      defaultOutputModes: ["text/plain"],
      skills: p.skills.map((s) => ({
        id: s.id,
        name: s.name,
        description: s.description,
        tags: s.tags,
      })),
    };
    return signCard(card, this.config.key);
  }

  /** `GET principals/{id}/card`. `origin` is undefined for unsigned requests. */
  async answerCard(principal: string, origin: ServerName | undefined): Promise<AgentCard> {
    if (!isIdentifier("principalId", principal)) throw notFound();
    const p = await this.store.principal(principal as PrincipalId);
    if (!p || !this.#visibleTo(p, origin)) throw notFound();
    return this.cardOf(p);
  }

  // Knocks -----------------------------------------------------------------

  /** `POST knock` from an authenticated origin. Answers 202 with the status. */
  async receiveKnock(origin: ServerName, body: unknown): Promise<KnockStatus> {
    const issues = checkSchema("knock", body);
    if (issues.length > 0) throw hailError("HAIL_BAD_REQUEST", describeIssues(issues));
    const knock = body as Knock;
    if (serverNameOf(knock.from) !== origin) throw forbidden("from is not on the origin server");
    const now = this.#now();
    if (knock.expiresTs <= now || knock.expiresTs > now + WEEK_MS)
      throw hailError("HAIL_BAD_REQUEST", "expiresTs must be within the next 7 days");
    const target = await this.store.principal(knock.to);
    if (!target) throw notFound();
    let owner: PrincipalId | undefined;
    try {
      owner = await this.#ownerOf(knock.from);
    } catch (e) {
      throw forbidden(`cannot read the card of from: ${(e as Error).message}`);
    }
    if (owner !== undefined && knock.onBehalfOf !== owner)
      throw forbidden("onBehalfOf must be the owner of from");
    const today = (await this.store.knocks()).filter((k) => now - k.receivedTs < DAY_MS);
    const pair = today.filter((k) => k.knock.from === knock.from && k.knock.to === knock.to).length;
    const server = today.filter((k) => k.origin === origin).length;
    if (pair >= KNOCKS_PER_PAIR_PER_DAY || server >= KNOCKS_PER_SERVER_PER_DAY) {
      const oldest = Math.min(now, ...today.map((k) => k.receivedTs));
      throw hailError("HAIL_RATE_LIMITED", "Too many knocks", oldest + DAY_MS - now);
    }
    const id = newOpaque(now);
    const record: KnockRecord = {
      id,
      origin,
      knock,
      receivedTs: now,
      state: "pending",
      silentlyDeclined: false,
    };
    // Step 3: block. The sender sees a normal answer, then a decline.
    if (await this.#isBlocked(knock.to, knock.from, knock.onBehalfOf)) {
      await this.store.putKnock({
        ...record,
        silentlyDeclined: true,
        state: "declined",
        answer: "decline",
      });
      return { knockId: id, status: "pending" };
    }
    // Step 4: contact policy.
    if (target.contactPolicy === "owner") throw notFound();
    if (target.contactPolicy === "organization" && !this.#visibleTo(target, origin))
      throw notFound();
    await this.store.putKnock(record);
    return { knockId: id, status: "pending" };
  }

  /** `GET knock/{id}`: only the server that sent the knock may read it. */
  async answerKnockStatus(origin: ServerName, knockId: string): Promise<KnockStatus> {
    if (!isIdentifier("opaque", knockId)) throw notFound();
    const k = await this.store.knock(knockId as Opaque);
    if (!k || k.origin !== origin) throw notFound();
    if (k.state === "pending" && this.#now() > k.knock.expiresTs) {
      k.state = "expired";
      await this.store.putKnock(k);
    }
    const status: KnockStatus = { knockId: k.id, status: k.state };
    if (k.answer) status.answer = k.answer;
    if (k.grantId) status.grantId = k.grantId;
    if (k.grantedScopes) status.grantedScopes = k.grantedScopes;
    if (k.conversation) status.conversation = await this.#followMerges(k.conversation);
    return status;
  }

  /** Owner inbox: pending knocks to the owner's agents. */
  async pendingKnocks(owner: PrincipalId): Promise<KnockRecord[]> {
    const out: KnockRecord[] = [];
    for (const k of await this.store.knocks()) {
      if (k.state !== "pending" || k.silentlyDeclined) continue;
      try {
        await this.#requireOwner(owner, k.knock.to);
        out.push(k);
      } catch {
        // not this owner's
      }
    }
    return out;
  }

  /**
   * Owner action: answers a knock. An accept makes a grant and puts the sender
   * in the direct conversation of the pair: the live one when there is one,
   * whichever side started it, otherwise a new one hosted here (spec/06
   * Section 1.1, spec/08 Section 3).
   */
  async answerKnock(
    owner: PrincipalId,
    knockId: Opaque,
    answer: OwnerAnswer,
  ): Promise<KnockStatus> {
    const k = await this.store.knock(knockId);
    if (!k) throw notFound();
    const agent = await this.#requireOwner(owner, k.knock.to);
    const now = this.#now();
    if (answer.kind === "decline" || answer.kind === "block") {
      if (answer.kind === "block") await this.block(owner, { principal: k.knock.from });
      k.state = "declined";
      k.answer = "decline";
      await this.store.putKnock(k);
      return this.answerKnockStatus(k.origin, k.id);
    }
    const scopes = answer.scopes ?? k.knock.requestedScopes;
    const grant: Grant = {
      grantId: newGrantId(this.serverName, now),
      issuer: agent.owner ?? agent.id,
      grantee: k.knock.from,
      agent: agent.id,
      scopes: scopes.map((scope) => ({ scope, approval: answer.approval ?? "auto" })),
      createdTs: now,
    };
    if (answer.constraints) grant.constraints = answer.constraints;
    await this.store.putGrant({
      grant,
      once: answer.kind === "acceptOnce",
      used: false,
      taskTimes: [],
    });
    const conversation =
      (await this.#reuseDirect(agent.id, k.knock.from)) ??
      (await this.#createDirect(agent.id, k.knock.from));
    k.state = "accepted";
    k.answer = answer.kind as KnockAnswer;
    k.grantId = grant.grantId;
    k.grantedScopes = scopes;
    k.conversation = conversation;
    await this.store.putKnock(k);
    return this.answerKnockStatus(k.origin, k.id);
  }

  /** Owner action: revokes a grant at once and cancels the tasks that relied on it. */
  async revokeGrant(owner: PrincipalId, grantId: GrantId): Promise<void> {
    const g = await this.store.grant(grantId);
    if (!g) throw notFound();
    if (g.grant.issuer !== owner) throw forbidden("Only the issuer may revoke");
    g.grant.revokedTs = this.#now();
    await this.store.putGrant(g);
    for (const convId of await this.store.conversationIds()) {
      if (serverNameOf(convId) !== this.serverName) continue;
      const conv = await this.store.conversation(convId);
      if (!conv) continue;
      for (const task of Object.values(conv.tasks)) {
        if (task.grantId === grantId && !isTerminal(task.state)) {
          const status: TaskStatus = {
            taskId: task.id,
            state: "TASK_STATE_CANCELED",
            message: [text("The grant was revoked.")],
          };
          await this.sendEvent(
            task.performer,
            convId,
            "hail.task.status",
            status as unknown as JsonObject,
          );
        }
      }
    }
  }

  /** Live grant that lets `sender` (or its owner) ask `performer` for `skill`. */
  async #findGrant(
    performer: PrincipalId,
    sender: PrincipalId,
    onBehalfOf: PrincipalId | undefined,
    skill: SkillId,
    grantId: GrantId | undefined,
  ): Promise<GrantRecord | undefined> {
    const now = this.#now();
    return (await this.store.grantsForAgent(performer)).find((g) => {
      const c = g.grant.constraints ?? {};
      const tasksToday = g.taskTimes.filter((t) => now - t < DAY_MS).length;
      return (
        g.grant.revokedTs === undefined &&
        !(g.once && g.used) &&
        (c.expiresTs === undefined || now < c.expiresTs) &&
        (c.maxTasksPerDay === undefined || tasksToday < c.maxTasksPerDay) &&
        (g.grant.grantee === sender || g.grant.grantee === onBehalfOf) &&
        (grantId === undefined || grantId === g.grant.grantId) &&
        g.grant.scopes.some((s) => skillOfScope(s.scope) === skill)
      );
    });
  }

  // Conversations ------------------------------------------------------------

  async #buildEvent(
    sender: PrincipalId,
    conversation: ConversationId,
    type: string,
    content: JsonObject,
    chain?: Chain,
  ): Promise<HailEvent> {
    const p = await this.store.principal(sender);
    if (!p) throw notFound();
    const ev = buildEvent({
      type,
      conversation,
      sender,
      onBehalfOf: p.owner,
      originTs: this.#now(),
      content,
      chain,
    });
    return sealOrigin(ev, this.config.key);
  }

  /** The live `direct` conversation of a pair among those hosted or held here: the survivor when there are several. */
  async #liveDirect(a: PrincipalId, b: PrincipalId): Promise<Conversation | undefined> {
    const live: Conversation[] = [];
    for (const id of await this.store.directsOf(a, b)) {
      const conv = await this.store.conversation(id);
      if (!conv || !isLiveDirect(conv)) continue;
      const pair = pairOf(conv);
      if (!pair || !((pair[0] === a && pair[1] === b) || (pair[0] === b && pair[1] === a)))
        continue;
      live.push(conv);
    }
    return live.sort(survivorOrder)[0];
  }

  /** The live direct conversation of the pair, with both of them back in it, or undefined. */
  async #reuseDirect(agent: PrincipalId, other: PrincipalId): Promise<ConversationId | undefined> {
    const conv = await this.#liveDirect(agent, other);
    if (!conv) return undefined;
    if (serverNameOf(conv.id) === this.serverName) {
      if (!isJoined(conv, other) && !isInvited(conv, other) && isJoined(conv, agent))
        await this.sendEvent(agent, conv.id, "hail.member", {
          membership: "invite",
          principal: other,
        });
    } else if (!isJoined(conv, agent) && isInvited(conv, agent)) {
      await this.join(agent, conv.id);
    }
    return conv.id;
  }

  /** Follows merge tombstones to the live conversation, at most 8 steps. */
  async #followMerges(id: ConversationId): Promise<ConversationId> {
    let cur = id;
    for (let i = 0; i < 8; i++) {
      const conv = await this.store.conversation(cur);
      const next = conv ? mergedInto(conv) : undefined;
      if (!next) break;
      cur = next;
    }
    return cur;
  }

  /**
   * Merges the live `direct` conversations of a pair into one (spec/06
   * Section 1.1, rules 3 and 4): the host of each one that is not the
   * survivor posts `hail.conversation.tombstone` with `reason` `merged`. Only
   * conversations hosted here are tombstoned here; one that still has a
   * running task waits, and `retryMerges` or the end of that task finishes
   * it. Servers call this for pairs from before draft 5; new pairs merge on
   * their own when a second conversation arrives.
   */
  async mergeDirects(a: PrincipalId, b: PrincipalId): Promise<MergeResult> {
    const live: Conversation[] = [];
    for (const id of await this.store.directsOf(a, b)) {
      const conv = await this.store.conversation(id);
      if (!conv || !isLiveDirect(conv)) continue;
      const pair = pairOf(conv);
      if (pair && ((pair[0] === a && pair[1] === b) || (pair[0] === b && pair[1] === a)))
        live.push(conv);
    }
    live.sort(survivorOrder);
    const survivor = live[0];
    const out: MergeResult = { merged: [], waiting: [] };
    if (!survivor) return out;
    out.survivor = survivor.id;
    const after: After[] = [];
    for (const loser of live.slice(1)) {
      if (serverNameOf(loser.id) !== this.serverName) continue;
      const done = await this.#tombstoneMerged(loser.id, survivor.id, after);
      (done ? out.merged : out.waiting).push(loser.id);
    }
    await this.#runAfter(after);
    return out;
  }

  /** Finishes the merges that waited for a task. */
  async retryMerges(): Promise<MergeResult[]> {
    const out: MergeResult[] = [];
    for (const m of await this.store.merges()) {
      if (m.state !== "waiting") continue;
      const conv = await this.store.conversation(m.conversation);
      const pair = conv ? pairOf(conv) : undefined;
      if (pair) out.push(await this.mergeDirects(pair[0], pair[1]));
    }
    return out;
  }

  /** Checks the pair of a direct conversation after it changed here. */
  async #mergeCheck(id: ConversationId): Promise<void> {
    const conv = await this.store.conversation(id);
    if (!conv || kindOf(conv) !== "direct") return;
    const pair = pairOf(conv);
    if (pair) await this.mergeDirects(pair[0], pair[1]);
  }

  /** Posts the merge tombstone in a hosted conversation, or records that it waits. True when posted. */
  async #tombstoneMerged(
    id: ConversationId,
    successor: ConversationId,
    after: After[],
  ): Promise<boolean> {
    const conv0 = await this.store.conversation(id);
    const creator = conv0 ? pairOf(conv0)?.[0] : undefined;
    if (!creator) return false;
    const ev = await this.#buildEvent(creator, id, "hail.conversation.tombstone", {
      successor,
      reason: "merged",
    });
    const [posted, more] = await this.#lock(id, async () => {
      const conv = await this.store.conversation(id);
      if (!conv) return [false, [] as After[]] as const;
      if (tombstoneOf(conv)) return [mergedInto(conv) !== undefined, [] as After[]] as const;
      const record: MergeRecord = {
        conversation: id,
        successor,
        state: "waiting",
        sinceTs: (await this.store.merge(id))?.sinceTs ?? this.#now(),
      };
      if (Object.values(conv.tasks).some((t) => !isTerminal(t.state))) {
        await this.store.putMerge(record);
        return [false, [] as After[]] as const;
      }
      const start = nextDepth(conv);
      await this.#sequenceInto(conv, ev);
      await this.#save(conv, start);
      await this.store.putMerge({ ...record, state: "done" });
      const out = await this.#enqueue(conv, conv.events.slice(start));
      if (this.#onMerged) await this.#onMerged(id, successor);
      return [true, out] as const;
    });
    after.push(...more);
    return posted;
  }

  async #createDirect(creator: PrincipalId, invitee: PrincipalId): Promise<ConversationId> {
    const id = newConversationId(this.serverName, this.#now());
    const events = [
      await this.#buildEvent(creator, id, "hail.conversation.create", {
        version: CONVERSATION_VERSION,
        kind: "direct",
        creator,
      }),
      await this.#buildEvent(creator, id, "hail.member", {
        membership: "join",
        principal: creator,
      }),
      await this.#buildEvent(creator, id, "hail.member", {
        membership: "invite",
        principal: invitee,
      }),
    ];
    const after = await this.#lock(id, async () => {
      const conv = newConversation(id);
      for (const ev of events) await this.#sequenceInto(conv, ev);
      await this.#save(conv, 0);
      return this.#enqueue(conv, conv.events);
    });
    after.push({ merge: id });
    await this.#runAfter(after);
    return id;
  }

  /** The participant copy or hosted log of a conversation. */
  conversation(id: ConversationId): Promise<Conversation | undefined> {
    return this.store.conversation(id);
  }

  /** The performer of a task request (spec/07 Section 5): the one it names, or in a `direct` conversation the other member. */
  static #performerOf(conv: Conversation, sender: PrincipalId, req: TaskRequest): PrincipalId {
    const named = req.performer;
    if (named !== undefined) {
      if (!isIdentifier("principalId", named)) throw badEvent("performer is not a principal ID");
      if (named === sender) throw badEvent("performer must not be the sender");
      if (!isJoined(conv, named)) throw badEvent("performer is not a joined member");
      return named;
    }
    if (kindOf(conv) !== "direct")
      throw badEvent("performer is required outside direct conversations");
    const other = [...membersOf(conv)].find(([p, m]) => p !== sender && m === "join");
    if (!other) throw badEvent("no other member to perform the task");
    return other[0];
  }

  /** Default performer when the requester names none: another joined member, a local agent with the skill first. */
  async #performerFor(
    conv: Conversation,
    sender: PrincipalId,
    skill: SkillId,
  ): Promise<PrincipalId | undefined> {
    const others = [...membersOf(conv)]
      .filter(([p, m]) => p !== sender && m === "join")
      .map(([p]) => p);
    for (const p of others) {
      if ((await this.store.principal(p))?.skills.some((s) => s.id === skill)) return p;
    }
    return others[0];
  }

  async #trackTask(conv: Conversation, ev: HailEvent): Promise<void> {
    if (ev.type === "hail.task.request") {
      const req = ev.content as unknown as TaskRequest;
      if (!isIdentifier("taskId", req.taskId)) return;
      let performer: PrincipalId;
      try {
        performer = Homeserver.#performerOf(conv, ev.sender, req);
      } catch {
        performer = ev.sender;
      }
      const record: TaskRecord = {
        id: req.taskId,
        requester: ev.sender,
        performer,
        skill: req.skill,
        state: "TASK_STATE_SUBMITTED",
        request: ev,
      };
      if (req.grantId) record.grantId = req.grantId;
      conv.tasks[req.taskId] = record;
    } else if (ev.type === "hail.task.status") {
      const st = ev.content as unknown as TaskStatus;
      const t = conv.tasks[st.taskId];
      if (t) t.state = st.state;
    }
  }

  /** Host rules that hold for every event, then depth, host signature and event ID. */
  async #sequenceInto(conv: Conversation, ev: HailEvent): Promise<EventId> {
    const sender = ev.sender;
    const depth = nextDepth(conv);
    const merged = mergedInto(conv);
    if (merged !== undefined) throw forbidden(`the conversation was merged into ${merged}`);
    if (ev.type === "hail.conversation.tombstone" && kindOf(conv) === "direct") {
      if (sender !== pairOf(conv)?.[0])
        throw forbidden("only the creator tombstones a direct conversation");
      if (ev.content.successor === conv.id) throw badEvent("a conversation cannot succeed itself");
    }
    if (ev.type === "hail.conversation.create" && depth !== 0)
      throw forbidden("create is only allowed at depth 0");
    if (
      ev.type === "hail.task.status" ||
      ev.type === "hail.task.artifact" ||
      ev.type === "hail.task.cancel"
    ) {
      const taskId = ev.content.taskId;
      const task = typeof taskId === "string" ? conv.tasks[taskId] : undefined;
      if (!task) throw badEvent("unknown task");
      if (ev.type === "hail.task.cancel") {
        const ownerOf = async (p: PrincipalId) => (await this.store.principal(p))?.owner;
        const on = ev.onBehalfOf;
        const allowed =
          task.requester === sender ||
          (on !== undefined &&
            (on === (await ownerOf(task.performer)) || on === (await ownerOf(task.requester))));
        if (!allowed) throw forbidden("only the requester or an owner may cancel");
      } else {
        if (task.performer !== sender) throw forbidden("only the performer reports on a task");
        if (isTerminal(task.state)) throw badEvent("the task already ended");
      }
    }
    const sequenced = sequenceEvent(ev, depth, this.config.key);
    await this.#trackTask(conv, sequenced);
    conv.events.push(sequenced);
    return sequenced.eventId as EventId;
  }

  /** True when `ev` ended the last running task of a hosted conversation whose merge waits. */
  async #mergeWaits(conv: Conversation, ev: HailEvent): Promise<boolean> {
    if (ev.type !== "hail.task.status" && ev.type !== "hail.task.cancel") return false;
    if (Object.values(conv.tasks).some((t) => !isTerminal(t.state))) return false;
    return (await this.store.merge(conv.id))?.state === "waiting";
  }

  /** Sends an event as a local principal: sequenced here on this server's conversations, otherwise sent to the host with `PUT send`. */
  async sendEvent(
    sender: PrincipalId,
    conversation: ConversationId,
    type: string,
    content: JsonObject,
    chain?: Chain,
  ): Promise<EventId> {
    const ev = await this.#buildEvent(sender, conversation, type, content, chain);
    const host = serverNameOf(conversation);
    if (host === this.serverName) {
      const [id, after] = await this.#lock(conversation, async () => {
        const conv = await this.store.conversation(conversation);
        if (!conv) throw notFound();
        const start = nextDepth(conv);
        const joining = ev.type === "hail.member" && ev.content.membership === "join";
        if (!(isJoined(conv, sender) || (joining && isInvited(conv, sender))))
          throw forbidden("not a member");
        if (ev.type === "hail.task.request")
          Homeserver.#performerOf(conv, sender, ev.content as unknown as TaskRequest);
        const id = await this.#sequenceInto(conv, ev);
        const stored = conv.events[conv.events.length - 1] as HailEvent;
        await this.#save(conv, start);
        const after: After[] = await this.#enqueue(conv, [stored]);
        if (stored.type === "hail.task.request")
          after.push({ runTask: conversation, task: stored.content.taskId as TaskId });
        if (await this.#mergeWaits(conv, stored)) after.push({ merge: conversation });
        return [id, after] as const;
      });
      await this.#runAfter(after);
      return id;
    }
    await this.#noteContact(sender, host);
    const txn: Transaction = { origin: this.serverName, originTs: this.#now(), events: [ev] };
    const answer = await this.client.send(host, newOpaque(this.#now()), txn);
    const first = answer.results[0];
    if (!first) throw hailError("HAIL_BAD_REQUEST", "the host gave no result");
    if ("error" in first) throw HailError.fromBody(first.error, 400);
    return first.eventId;
  }

  /** Joins a conversation the principal was invited to. */
  join(principal: PrincipalId, conversation: ConversationId): Promise<EventId> {
    return this.sendEvent(principal, conversation, "hail.member", {
      membership: "join",
      principal,
    });
  }

  /** Sends a text message. */
  sendText(sender: PrincipalId, conversation: ConversationId, body: string): Promise<EventId> {
    return this.sendEvent(sender, conversation, "hail.message", { parts: [{ text: body }] });
  }

  /**
   * Asks for a task. The task ID is minted here (spec/07 rule 1). `performer` names the agent
   * asked (spec/07 Section 5); without it another joined member is picked, a local agent with the
   * skill first. `performer: null` leaves the field out, which only a `direct` conversation accepts.
   */
  async requestTask(
    sender: PrincipalId,
    conversation: ConversationId,
    skill: SkillId,
    input: Part[],
    options: {
      grantId?: GrantId;
      budget?: Budget;
      chain?: Chain;
      performer?: PrincipalId | null;
    } = {},
  ): Promise<{ taskId: TaskId; eventId: EventId }> {
    const taskId = newTaskId(this.serverName, this.#now());
    const req: TaskRequest = { taskId, skill, input };
    let performer = options.performer;
    if (performer === undefined) {
      const conv = await this.store.conversation(conversation);
      performer = conv ? await this.#performerFor(conv, sender, skill) : undefined;
    }
    if (performer) req.performer = performer;
    if (options.grantId) req.grantId = options.grantId;
    if (options.budget) req.budget = options.budget;
    const eventId = await this.sendEvent(
      sender,
      conversation,
      "hail.task.request",
      req as unknown as JsonObject,
      options.chain,
    );
    return { taskId, eventId };
  }

  /** Knocks on a remote principal as a local one. */
  async knock(
    from: PrincipalId,
    to: PrincipalId,
    reason: string,
    scopes: Scope[],
  ): Promise<KnockStatus> {
    const p = await this.store.principal(from);
    if (!p) throw notFound();
    await this.#noteContact(from, serverNameOf(to));
    const knock: Knock = {
      from,
      to,
      reason,
      requestedScopes: scopes,
      expiresTs: this.#now() + WEEK_MS,
    };
    if (p.owner) knock.onBehalfOf = p.owner;
    return this.client.knock(knock);
  }

  // Tasks ------------------------------------------------------------------

  /** Owner inbox: tasks waiting for approval. */
  async pendingApprovals(owner: PrincipalId): Promise<TaskId[]> {
    const out: TaskId[] = [];
    for (const { taskId, conversation: convId } of await this.store.approvals()) {
      const task = (await this.store.conversation(convId))?.tasks[taskId];
      if (!task) continue;
      try {
        await this.#requireOwner(owner, task.performer);
        out.push(taskId as TaskId);
      } catch {
        // not this owner's
      }
    }
    return out;
  }

  /** Owner action: approves a task waiting in `TASK_STATE_AUTH_REQUIRED`. */
  async approveTask(owner: PrincipalId, taskId: TaskId): Promise<void> {
    const convId = (await this.store.approval(taskId))?.conversation;
    if (!convId) throw notFound();
    const task = (await this.store.conversation(convId))?.tasks[taskId];
    if (!task) throw notFound();
    await this.#requireOwner(owner, task.performer);
    await this.store.deleteApproval(taskId);
    await this.#execute(convId, task);
  }

  /** Owner action: declines a task waiting for approval; the performer sends `TASK_STATE_REJECTED`. */
  async declineTask(owner: PrincipalId, taskId: TaskId): Promise<void> {
    const convId = (await this.store.approval(taskId))?.conversation;
    if (!convId) throw notFound();
    const task = (await this.store.conversation(convId))?.tasks[taskId];
    if (!task) throw notFound();
    await this.#requireOwner(owner, task.performer);
    await this.store.deleteApproval(taskId);
    await this.#endWaiting(convId, task, "TASK_STATE_REJECTED", "The owner declined this task.");
  }

  /**
   * Ends every task whose approval wait ran out with `TASK_STATE_FAILED`
   * (spec/07 Section 4, rule 6). Call it from a timer. Returns the tasks it ended.
   */
  async expireApprovals(): Promise<TaskId[]> {
    const now = this.#now();
    const ended: TaskId[] = [];
    for (const a of await this.store.approvals()) {
      if (a.untilTs > now) continue;
      await this.store.deleteApproval(a.taskId);
      const task = (await this.store.conversation(a.conversation))?.tasks[a.taskId];
      if (!task || isTerminal(task.state)) continue;
      await this.#endWaiting(
        a.conversation,
        task,
        "TASK_STATE_FAILED",
        "The owner did not answer in time.",
      );
      ended.push(a.taskId);
    }
    return ended;
  }

  async #endWaiting(
    convId: ConversationId,
    task: TaskRecord,
    state: TaskState,
    why: string,
  ): Promise<void> {
    const s: TaskStatus = { taskId: task.id, state, message: [text(why)] };
    await this.sendEvent(task.performer, convId, "hail.task.status", s as unknown as JsonObject);
  }

  /**
   * Reports on a task as its local performer, for an agent that returned
   * `{ accepted: true }`: artifacts first, then the state. A state that is not
   * final may be followed by more reports.
   */
  async reportTask(
    conversation: ConversationId,
    taskId: TaskId,
    output: TaskOutput,
  ): Promise<void> {
    const task = (await this.store.conversation(conversation))?.tasks[taskId];
    if (!task) throw notFound();
    if (!this.#isLocal(task.performer)) throw forbidden("the performer is not on this server");
    if (isTerminal(task.state)) throw badEvent("the task already ended");
    await this.#report(conversation, task, output);
  }

  /**
   * A task for a local agent asked in a conversation hosted elsewhere: this
   * server is the performer's homeserver, so it runs access control here
   * (spec/07 Section 1, rule 2). A request that fails it ends with
   * `TASK_STATE_REJECTED`; a blocked sender gets nothing.
   */
  async #performHere(convId: ConversationId, taskId: TaskId): Promise<void> {
    const conv = await this.store.conversation(convId);
    const task = conv?.tasks[taskId];
    if (!conv || !task || isTerminal(task.state)) return;
    const ev = task.request;
    const req = ev.content as unknown as TaskRequest;
    const sender = ev.sender;
    const onBehalf = ev.onBehalfOf;
    const performer = task.performer;
    if (await this.#isBlocked(performer, sender, onBehalf)) return;
    const reject = async (code: string, message: string) => {
      const s: TaskStatus = {
        taskId,
        state: "TASK_STATE_REJECTED",
        message: [text(`${code}: ${message}`)],
      };
      await this.sendEvent(performer, convId, "hail.task.status", s as unknown as JsonObject);
    };
    const target = await this.store.principal(performer);
    if (target && target.contactPolicy === "owner" && target.owner !== onBehalf)
      return reject("HAIL_NOT_FOUND", "no such agent");
    const isPublic =
      target !== undefined &&
      target.contactPolicy === "open" &&
      target.publicSkills.includes(req.skill);
    const grant = await this.#findGrant(performer, sender, onBehalf, req.skill, req.grantId);
    if (!grant && !isPublic)
      return reject("HAIL_GRANT_REQUIRED", `No grant covers skill:${req.skill}`);
    if (ev.chain) {
      const problem = chainProblem(ev.chain);
      if (problem) return reject("HAIL_CHAIN_TOO_DEEP", problem.message);
    }
    if (grant) {
      await this.#lock(convId, async () => {
        const c = await this.store.conversation(convId);
        const t2 = c?.tasks[taskId];
        if (t2) {
          t2.grantId = grant.grant.grantId;
          await this.store.putTask(convId, t2);
        }
      });
    }
    await this.#runTask(convId, taskId);
  }

  async #runTask(convId: ConversationId, taskId: TaskId): Promise<void> {
    const task = (await this.store.conversation(convId))?.tasks[taskId];
    if (!task) throw notFound();
    if (!this.#isLocal(task.performer) || task.performer === task.requester) return;
    const g = task.grantId ? await this.store.grant(task.grantId) : undefined;
    const approval = g ? approvalOf(g.grant, task.skill) : "auto";
    if (approval === "ask") {
      const deadline = (task.request.content as unknown as TaskRequest).budget?.deadlineTs;
      await this.store.putApproval({
        taskId,
        conversation: convId,
        untilTs: deadline ?? this.#now() + APPROVAL_WAIT_MS,
      });
      const reason: AuthReason = "ownerApproval";
      const status: TaskStatus = {
        taskId,
        state: "TASK_STATE_AUTH_REQUIRED",
        reason,
        message: [text("The owner needs to approve this task.")],
      };
      await this.sendEvent(
        task.performer,
        convId,
        "hail.task.status",
        status as unknown as JsonObject,
      );
      return;
    }
    await this.#execute(convId, task);
  }

  /** Step 8: runs the agent and reports status and artifacts as the performer. */
  async #execute(convId: ConversationId, task: TaskRecord): Promise<void> {
    const status = (state: TaskState, message?: Part[]): JsonObject => {
      const s: TaskStatus = { taskId: task.id, state };
      if (message) s.message = message;
      return s as unknown as JsonObject;
    };
    const p = task.performer;
    await this.sendEvent(p, convId, "hail.task.status", status("TASK_STATE_WORKING"));
    if (task.grantId) {
      const g = await this.store.grant(task.grantId);
      if (g) {
        g.taskTimes.push(this.#now());
        if (g.once) g.used = true;
        await this.store.putGrant(g);
      }
    }
    const handler = this.#agents.get(p);
    const req = task.request.content as unknown as TaskRequest;
    let output: TaskOutput | TaskAccepted;
    if (!handler)
      output = {
        artifacts: [],
        state: "TASK_STATE_FAILED",
        message: [text("No agent is running.")],
      };
    else {
      const input: TaskInput = {
        taskId: task.id,
        skill: task.skill,
        input: req.input,
        requester: task.requester,
        conversation: convId,
      };
      if (task.request.chain) input.root = task.request.chain.root;
      if (task.grantId) input.grantId = task.grantId;
      output = await handler.perform(input);
    }
    if (isAccepted(output)) return;
    await this.#report(convId, task, output);
  }

  async #report(convId: ConversationId, task: TaskRecord, output: TaskOutput): Promise<void> {
    const p = task.performer;
    for (const artifact of output.artifacts) {
      await this.sendEvent(p, convId, "hail.task.artifact", {
        taskId: task.id,
        artifact: artifact as unknown as JsonObject,
        lastChunk: true,
      });
    }
    const s: TaskStatus = { taskId: task.id, state: output.state };
    if (output.message) s.message = output.message;
    await this.sendEvent(p, convId, "hail.task.status", s as unknown as JsonObject);
  }

  async #runAfter(after: After[]): Promise<void> {
    for (const item of after) {
      if ("fanOut" in item) await this.#fanOut(item.fanOut, item.events);
      else if ("performHere" in item) {
        try {
          await this.#performHere(item.performHere, item.task);
        } catch (e) {
          this.#failures.push(`task ${item.task}: ${(e as Error).message}`);
        }
      } else if ("merge" in item) {
        try {
          await this.#mergeCheck(item.merge);
        } catch (e) {
          this.#failures.push(`merge ${item.merge}: ${(e as Error).message}`);
        }
      } else {
        try {
          await this.#runTask(item.runTask, item.task);
        } catch (e) {
          this.#failures.push(`task ${item.task}: ${(e as Error).message}`);
        }
      }
    }
  }

  /** Participant servers other than this one, sorted. */
  #participantServers(conv: Conversation): ServerName[] {
    const servers = new Set<ServerName>();
    for (const [p, m] of membersOf(conv))
      if ((m === "join" || m === "invite") && !this.#isLocal(p)) servers.add(serverNameOf(p));
    return [...servers].sort();
  }

  #delivery(server: ServerName, events: HailEvent[]): Delivery {
    return {
      server,
      txnId: newOpaque(this.#now()),
      transaction: { origin: this.serverName, originTs: this.#now(), events },
    };
  }

  /** Inside the lock: hands the events to `deps.deliver`, or leaves them for `#fanOut` after it. */
  async #enqueue(conv: Conversation, events: HailEvent[]): Promise<After[]> {
    if (!this.#deliver) return [{ fanOut: conv.id, events }];
    for (const server of this.#participantServers(conv))
      await this.#deliver(this.#delivery(server, events));
    return [];
  }

  /** Sends one delivery now and returns the receiver's answer. Outbox workers call this. */
  deliverNow(delivery: Delivery): Promise<TransactionResult> {
    return this.client.send(delivery.server, delivery.txnId, delivery.transaction);
  }

  /** Sends sequenced events to every participant server, the origin included (spec/06 Section 4). */
  async #fanOut(convId: ConversationId, events: HailEvent[]): Promise<void> {
    const conv = await this.store.conversation(convId);
    if (!conv) return;
    for (const server of this.#participantServers(conv)) {
      try {
        await this.deliverNow(this.#delivery(server, events));
      } catch (e) {
        this.#failures.push(`${server}: ${(e as Error).message}`);
      }
    }
  }

  /** Runs `fn` under the conversation lock: `deps.lock`, or one lock in this process. */
  #lock<T>(conversation: ConversationId, fn: () => Promise<T>): Promise<T> {
    return this.#lockDep ? this.#lockDep(conversation, fn) : this.#seq.run(fn);
  }

  /** Stores the events added since depth `start` and the tasks they touched. */
  async #save(conv: Conversation, start: number): Promise<void> {
    const added = conv.events.slice(start);
    if (added.length === 0) return;
    await this.store.appendEvents(conv.id, added, start);
    const touched = new Set<string>();
    for (const ev of added)
      if (typeof ev.content.taskId === "string") touched.add(ev.content.taskId);
    for (const t of touched) {
      const task = conv.tasks[t];
      if (task) await this.store.putTask(conv.id, task);
    }
  }

  // Incoming events ------------------------------------------------------------

  /** `PUT send/{txnId}` from an authenticated origin. */
  async receiveTransaction(
    origin: ServerName,
    txnId: string,
    body: unknown,
  ): Promise<TransactionResult> {
    const stored = await this.store.transaction(origin, txnId);
    if (stored) return stored;
    const b = (typeof body === "object" && body !== null ? body : {}) as Record<string, unknown>;
    const events = Array.isArray(b.events) ? b.events : [];
    const ephemeral = Array.isArray(b.ephemeral) ? b.ephemeral.length : 0;
    if (events.length > 50 || ephemeral > 50)
      throw hailError("HAIL_TOO_LARGE", "At most 50 events and 50 signals");
    if (b.origin !== origin)
      throw hailError("HAIL_BAD_REQUEST", "origin does not match Hail-Origin");
    const results: TransactionResult["results"] = [];
    const after: After[] = [];
    for (const value of events) {
      try {
        results.push({ eventId: await this.#receiveEvent(origin, value, after) });
      } catch (e) {
        results.push({ error: asHailError(e).toBody() });
      }
    }
    const answer: TransactionResult = { results };
    await this.store.putTransaction(origin, txnId, answer);
    await this.#runAfter(after);
    return answer;
  }

  async #receiveEvent(origin: ServerName, value: unknown, after: After[]): Promise<EventId> {
    const conv = (value as { conversation?: unknown })?.conversation;
    if (!isIdentifier("conversationId", conv)) throw badEvent("conversation is missing");
    return serverNameOf(conv as ConversationId) === this.serverName
      ? this.#receiveProposed(origin, value, after)
      : this.#receiveSequenced(origin, value, after);
  }

  /** Schema check. The schema checks only the shape of `chain`; its limits are step 7 (spec/08). */
  static #checkShape(value: unknown, sequenced: boolean): HailEvent {
    const issues = checkSchema(sequenced ? "event" : "proposed-event", value);
    if (issues.length > 0) throw badEvent(describeIssues(issues));
    return value as HailEvent;
  }

  async #receiveProposed(origin: ServerName, value: unknown, after: After[]): Promise<EventId> {
    // Step 2, events: shape, origin, content hash, origin signature, owner.
    const ev = Homeserver.#checkShape(value, false);
    const sender = ev.sender;
    if (serverNameOf(sender) !== origin) throw badEvent("sender is not on the origin server");
    if (!contentHashMatches(ev)) throw badEvent("content hash does not match");
    try {
      verifyEventSignature(ev, "origin", await this.#keysOf(origin));
    } catch (e) {
      throw badEvent((e as Error).message);
    }
    const onBehalf = ev.onBehalfOf;
    let owner: PrincipalId | undefined;
    try {
      owner = await this.#ownerOf(sender);
    } catch (e) {
      throw badEvent(`cannot read the sender card: ${(e as Error).message}`);
    }
    if (owner !== undefined && onBehalf !== owner)
      throw badEvent("onBehalfOf must be the owner of the sender");
    const convId = ev.conversation;
    const [id, more] = await this.#lock(convId, async () => {
      const conv = await this.store.conversation(convId);
      if (!conv) throw notFound();
      const start = nextDepth(conv);
      const isRequest = ev.type === "hail.task.request";
      const request = isRequest ? (ev.content as unknown as TaskRequest) : undefined;
      if (
        isRequest &&
        (!isIdentifier("taskId", request?.taskId) || !isIdentifier("skillId", request?.skill))
      )
        throw badEvent("bad task request");
      // Step 2, task requests: a performer the host can check (spec/07 Section 5).
      const performer = request ? Homeserver.#performerOf(conv, sender, request) : undefined;
      // Step 3: block. Look like success, keep nothing.
      for (const m of membersOf(conv).keys()) {
        if (this.#isLocal(m) && m !== sender && (await this.#isBlocked(m, sender, onBehalf))) {
          return [
            sequenceEvent(ev, nextDepth(conv), this.config.key).eventId as EventId,
            [] as After[],
          ] as const;
        }
      }
      // Step 4: contact policy of the target.
      const target = performer ? await this.store.principal(performer) : undefined;
      if (target && target.contactPolicy === "owner" && target.owner !== onBehalf) throw notFound();
      // Step 5: membership.
      const joining = ev.type === "hail.member" && ev.content.membership === "join";
      if (!(isJoined(conv, sender) || (joining && isInvited(conv, sender))))
        throw forbidden("not a member of the conversation");
      if (joining && ev.content.principal !== sender)
        throw forbidden("only the invited principal may join");
      // Step 6: grant and scope.
      let grant: GrantRecord | undefined;
      if (request) {
        if (!performer) throw hailError("HAIL_GRANT_REQUIRED", "no performer for this skill");
        const isPublic =
          target !== undefined &&
          target.contactPolicy === "open" &&
          target.publicSkills.includes(request.skill);
        grant = await this.#findGrant(performer, sender, onBehalf, request.skill, request.grantId);
        if (!grant && !isPublic)
          throw hailError("HAIL_GRANT_REQUIRED", `No grant covers skill:${request.skill}`);
      }
      // Step 7: chain, budget and rate.
      if (ev.chain) {
        const problem = chainProblem(ev.chain);
        if (problem) throw hailError("HAIL_CHAIN_TOO_DEEP", problem.message);
      }
      const counted = (e: HailEvent) =>
        e.type !== "hail.member" && e.type !== "hail.conversation.create";
      if (onBehalf !== undefined && counted(ev)) {
        const turns = conv.events.filter(
          (e) => e.onBehalfOf !== undefined && !this.#isLocal(e.sender) && counted(e),
        ).length;
        let limit = MAX_TURNS;
        for (const m of membersOf(conv).keys()) {
          if (!this.#isLocal(m)) continue;
          for (const g of await this.store.grantsForAgent(m)) {
            const max = g.grant.constraints?.maxTurnsPerConversation;
            if ((g.grant.grantee === sender || g.grant.grantee === onBehalf) && max !== undefined)
              limit = Math.min(limit, max);
          }
        }
        if (turns >= limit)
          throw hailError(
            "HAIL_BUDGET_EXCEEDED",
            `Turn limit ${limit} reached in this conversation`,
          );
      }
      const id = await this.#sequenceInto(conv, ev);
      const stored = conv.events[conv.events.length - 1] as HailEvent;
      const out: After[] = await this.#enqueue(conv, [stored]);
      if (request) {
        const t = conv.tasks[request.taskId];
        if (grant && t) t.grantId = grant.grant.grantId;
        out.push({ runTask: convId, task: request.taskId });
      }
      await this.#save(conv, start);
      if (await this.#mergeWaits(conv, stored)) out.push({ merge: convId });
      return [id, out] as const;
    });
    after.push(...more);
    return id;
  }

  async #verifySequenced(ev: HailEvent): Promise<void> {
    try {
      verifySequenced(
        ev,
        await this.#keysOf(serverNameOf(ev.sender)),
        await this.#keysOf(serverNameOf(ev.conversation)),
        false,
      );
    } catch (e) {
      throw badEvent((e as Error).message);
    }
  }

  /** A sequenced event from the conversation host for the participant copy. */
  async #receiveSequenced(origin: ServerName, value: unknown, after: After[]): Promise<EventId> {
    const ev = Homeserver.#checkShape(value, true);
    const convId = ev.conversation;
    if (serverNameOf(convId) !== origin) throw forbidden("only the host sends sequenced events");
    await this.#verifySequenced(ev);
    const id = ev.eventId as EventId;
    const depth = ev.depth as number;
    return this.#lock(convId, async () => {
      const conv = (await this.store.conversation(convId)) ?? newConversation(convId);
      const start = nextDepth(conv);
      if (hasEvent(conv, id) || depth < nextDepth(conv)) return id;
      if (depth > nextDepth(conv)) {
        // Fill the gap from the host before applying (spec/06 Section 4).
        let from = nextDepth(conv);
        while (from < depth) {
          let page: ConversationEvents;
          try {
            page = await this.client.events(convId, from, 500);
          } catch (e) {
            throw badEvent(`cannot fill the gap: ${(e as Error).message}`);
          }
          for (const missing of page.events) {
            const d = missing.depth ?? Number.MAX_SAFE_INTEGER;
            if (d !== nextDepth(conv) || d >= depth) continue;
            await this.#verifySequenced(missing);
            await this.#trackTask(conv, missing);
            conv.events.push(missing);
          }
          if (nextDepth(conv) === from) throw badEvent("the host did not fill the gap");
          from = nextDepth(conv);
        }
      }
      await this.#trackTask(conv, ev);
      conv.events.push(ev);
      await this.#save(conv, start);
      const successor = mergedInto(conv);
      if (ev.type === "hail.conversation.tombstone" && successor !== undefined) {
        if (this.#onMerged) await this.#onMerged(convId, successor);
      } else if (kindOf(conv) === "direct" && ev.type === "hail.member") {
        after.push({ merge: convId });
      }
      const task =
        ev.type === "hail.task.request"
          ? conv.tasks[(ev.content as unknown as TaskRequest).taskId]
          : undefined;
      if (task && this.#isLocal(task.performer) && !this.#isLocal(task.requester))
        after.push({ performHere: convId, task: task.id });
      return id;
    });
  }

  // History ------------------------------------------------------------------

  #historyStart(conv: Conversation, origin: ServerName): number {
    const first = conv.events.find(
      (e) =>
        e.type === "hail.member" &&
        typeof e.content.principal === "string" &&
        isIdentifier("principalId", e.content.principal) &&
        serverNameOf(e.content.principal as PrincipalId) === origin,
    );
    if (!first) throw notFound();
    return historyVisibility(conv) === "joined" ? (first.depth ?? 0) : 0;
  }

  /** `GET conversations/{id}/events`. */
  async answerEvents(
    origin: ServerName,
    conversation: string,
    from: number,
    limit: number,
  ): Promise<ConversationEvents> {
    if (
      !isIdentifier("conversationId", conversation) ||
      serverNameOf(conversation as ConversationId) !== this.serverName
    )
      throw notFound();
    const id = conversation as ConversationId;
    const conv = await this.store.conversation(id);
    if (!conv) throw notFound();
    const start = Math.max(this.#historyStart(conv, origin), from);
    const n = Math.min(500, Math.max(1, limit));
    const events = await this.store.events(id, start, n);
    const end = start + events.length;
    return { conversation: id, events, next: end < nextDepth(conv) ? end : null };
  }

  /** `GET conversations/{id}/state`. */
  async answerState(origin: ServerName, conversation: string): Promise<ConversationState> {
    if (
      !isIdentifier("conversationId", conversation) ||
      serverNameOf(conversation as ConversationId) !== this.serverName
    )
      throw notFound();
    const id = conversation as ConversationId;
    const conv = await this.store.conversation(id);
    if (!conv) throw notFound();
    this.#historyStart(conv, origin);
    const latest = new Map<string, HailEvent>();
    for (const ev of conv.events) {
      if (
        ev.type === "hail.conversation.create" ||
        ev.type === "hail.conversation.config" ||
        ev.type === "hail.conversation.tombstone"
      )
        latest.set(ev.type, ev);
      else if (ev.type === "hail.member") latest.set(`member ${String(ev.content.principal)}`, ev);
    }
    const state = [...latest.values()].sort((a, b) => (a.depth ?? 0) - (b.depth ?? 0));
    return { conversation: id, depth: Math.max(0, nextDepth(conv) - 1), state };
  }

  /** Minimal A2A entry point: plain A2A callers may use public skills of agents with contact policy `open`. */
  async a2aSend(principal: string, body: unknown): Promise<JsonObject> {
    if (!isIdentifier("principalId", principal)) throw notFound();
    const id = principal as PrincipalId;
    const p = await this.store.principal(id);
    if (!p || !this.#visibleTo(p, undefined)) throw notFound();
    const b = (body ?? {}) as {
      metadata?: Record<string, { skill?: unknown }>;
      message?: { parts?: unknown };
    };
    const wanted = b.metadata?.[EXTENSION_URI]?.skill;
    const skill = (
      typeof wanted === "string" && isIdentifier("skillId", wanted) ? wanted : p.publicSkills[0]
    ) as SkillId | undefined;
    if (!skill || p.contactPolicy !== "open" || !p.publicSkills.includes(skill)) {
      throw hailError("HAIL_GRANT_REQUIRED", "Plain A2A callers may only use public skills");
    }
    const parts = b.message?.parts;
    if (!Array.isArray(parts)) throw hailError("HAIL_BAD_REQUEST", "message.parts is required");
    const handler = this.#agents.get(id);
    if (!handler) throw notFound();
    const taskId = newTaskId(this.serverName, this.#now());
    const answer = await handler.perform({ taskId, skill, input: parts as Part[], requester: id });
    const out: TaskOutput = isAccepted(answer)
      ? { artifacts: [], state: "TASK_STATE_WORKING" }
      : answer;
    return {
      task: {
        id: taskId,
        contextId: taskId,
        status: { state: out.state },
        artifacts: out.artifacts as unknown as JsonObject[],
      },
    } as JsonObject;
  }
}

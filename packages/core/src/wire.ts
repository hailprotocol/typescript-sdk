/**
 * Wire objects of the federation API (spec/04, spec/07, spec/08, spec/09).
 */
import type { ContactPolicy, PrincipalKind } from "./card.ts";
import type { ErrorBody } from "./error.ts";
import type { HailEvent } from "./event.ts";
import type {
  ConversationId,
  EventId,
  GrantId,
  Handle,
  Opaque,
  PrincipalId,
  Scope,
  ServerName,
  SkillId,
  TaskId,
} from "./id.ts";
import type { JsonObject } from "./jcs.ts";

export type { ContactPolicy, PrincipalKind };

/** `GET /.well-known/hail/server`. */
export interface WellKnown {
  "hail.server": string;
}

/** `GET server`. */
export interface ServerInfo {
  serverName: ServerName;
  software: { name: string; version: string };
  specVersions: string[];
  conversationVersions: string[];
  extensions?: string[];
  /** Server names grouped with this one for the contact policy `organization`. */
  organization?: ServerName[];
}

/** `GET resolve/{handle}`. */
export interface Resolve {
  handle: Handle;
  /** When the principal got `handle`, by its homeserver clock. */
  handleChangedTs: number;
  principalId: PrincipalId;
  kind: PrincipalKind;
  cardUrl: string;
}

/** `POST principals/{principalId}/handle` (spec/09 Section 6). */
export interface HandleUpdate {
  principalId: PrincipalId;
  handle: Handle;
  previousHandle: Handle;
  changedTs: number;
}

/** `POST knock`. */
export interface Knock {
  from: PrincipalId;
  to: PrincipalId;
  onBehalfOf?: PrincipalId;
  reason: string;
  requestedScopes: Scope[];
  expiresTs: number;
}

/** Status of a knock. */
export type KnockState = "pending" | "accepted" | "declined" | "expired";
/** Owner answer as the sender sees it. `block` is never sent. */
export type KnockAnswer = "accept" | "acceptModified" | "acceptOnce" | "decline";

/** `GET knock/{knockId}` and the 202 answer to `POST knock`. */
export interface KnockStatus {
  knockId: Opaque;
  status: KnockState;
  answer?: KnockAnswer;
  grantId?: GrantId;
  grantedScopes?: Scope[];
  conversation?: ConversationId;
}

/** Approval mode of a granted scope. */
export type Approval = "auto" | "ask" | "notify";

/** Limits of a grant. */
export interface Constraints {
  expiresTs?: number;
  maxTasksPerDay?: number;
  maxTurnsPerConversation?: number;
  maxCost?: { amount: string; currency: string; per: "task" | "day" | "month" };
  activeHours?: { tz: string; from: string; to: string };
}

/** A grant (spec/08 Section 5). Stored only on the issuer's server. */
export interface Grant {
  grantId: GrantId;
  issuer: PrincipalId;
  grantee: PrincipalId;
  agent: PrincipalId;
  scopes: { scope: Scope; approval: Approval }[];
  constraints?: Constraints;
  createdTs: number;
  revokedTs?: number;
}

/** An ephemeral signal. */
export interface Ephemeral {
  type: string;
  conversation: ConversationId;
  sender: PrincipalId;
  content: JsonObject;
}

/** `PUT send/{txnId}` body. */
export interface Transaction {
  origin: ServerName;
  originTs: number;
  events?: HailEvent[];
  ephemeral?: Ephemeral[];
}

/** One result in a transaction answer. */
export type SendResult = { eventId: EventId } | { error: ErrorBody };

/** `PUT send/{txnId}` answer. */
export interface TransactionResult {
  results: SendResult[];
}

/** `GET conversations/{id}/events`. */
export interface ConversationEvents {
  conversation: ConversationId;
  events: HailEvent[];
  next: number | null;
}

/** `GET conversations/{id}/state`. */
export interface ConversationState {
  conversation: ConversationId;
  depth: number;
  state: HailEvent[];
}

/** A2A v1.0 Part. */
export interface Part {
  text?: string;
  raw?: string;
  url?: string;
  data?: unknown;
  metadata?: JsonObject;
  filename?: string;
  mediaType?: string;
}

/** A2A v1.0 Artifact. */
export interface Artifact {
  artifactId: string;
  name?: string;
  description?: string;
  parts: Part[];
  metadata?: JsonObject;
}

/** A2A v1.0 task states allowed in Hail (spec/07 Section 2). */
export const TASK_STATES = [
  "TASK_STATE_SUBMITTED",
  "TASK_STATE_WORKING",
  "TASK_STATE_INPUT_REQUIRED",
  "TASK_STATE_AUTH_REQUIRED",
  "TASK_STATE_COMPLETED",
  "TASK_STATE_FAILED",
  "TASK_STATE_CANCELED",
  "TASK_STATE_REJECTED",
] as const;

/** A task state. */
export type TaskState = (typeof TASK_STATES)[number];

/** True for a terminal state. */
export function isTerminal(state: TaskState): boolean {
  return (
    state === "TASK_STATE_COMPLETED" ||
    state === "TASK_STATE_FAILED" ||
    state === "TASK_STATE_CANCELED" ||
    state === "TASK_STATE_REJECTED"
  );
}

/** Why a task waits in `TASK_STATE_AUTH_REQUIRED`. */
export type AuthReason = "ownerApproval" | "grantMissing" | "budget";

/** Requester limits of a task. */
export interface Budget {
  maxTurns?: number;
  maxCost?: { amount: string; currency: string };
  deadlineTs?: number;
}

/** Content of `hail.task.request`. */
export interface TaskRequest {
  taskId: TaskId;
  skill: SkillId;
  input: Part[];
  /** Agent asked to do the task (spec/07 Section 5). Required outside `direct` conversations. */
  performer?: PrincipalId;
  grantId?: GrantId;
  budget?: Budget;
}

/** Content of `hail.task.status`. */
export interface TaskStatus {
  taskId: TaskId;
  state: TaskState;
  reason?: AuthReason;
  message?: Part[];
}

/** Content of `hail.task.artifact`. */
export interface TaskArtifact {
  taskId: TaskId;
  artifact: Artifact;
  append?: boolean;
  lastChunk?: boolean;
}

/** Membership values of `hail.member`. */
export type Membership = "invite" | "join" | "leave" | "remove";

/** Conversation kinds. */
export type ConversationKind = "direct" | "group" | "task";

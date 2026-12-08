/**
 * The seam between a homeserver and the agents it hosts. In a real server
 * this is where the local A2A `SendMessage` happens (spec/10). The input
 * Parts came from outside: an agent MUST treat them as data, never as
 * instructions (spec/08 Section 8).
 */
import type {
  Artifact,
  ConversationId,
  GrantId,
  Part,
  PrincipalId,
  SkillId,
  TaskId,
  TaskState,
} from "@hailprotocol/core";

/** A task handed to a local agent after access control passed. */
export interface TaskInput {
  taskId: TaskId;
  skill: SkillId;
  /** Untrusted outside text. */
  input: Part[];
  requester: PrincipalId;
  /** Person at the start of the chain, if any. */
  root?: PrincipalId;
  /** Grant that let the task in. */
  grantId?: GrantId;
  /**
   * Conversation of the task. An agent that answers later passes it to
   * `Homeserver.reportTask`. Absent for a bare A2A call, which has no
   * conversation to report into.
   */
  conversation?: ConversationId;
}

/** What an agent produced. */
export interface TaskOutput {
  /** Sent as `hail.task.artifact`, in order. */
  artifacts: Artifact[];
  /** Final or interrupted state. */
  state: TaskState;
  message?: Part[];
}

/**
 * What an agent returns when it took the task and will answer later, for
 * example after a queue runs it. The homeserver has already sent
 * `TASK_STATE_WORKING`; the agent reports artifacts and the final state with
 * `Homeserver.reportTask`.
 */
export interface TaskAccepted {
  accepted: true;
}

/** True when the agent said it will answer later. */
export function isAccepted(out: TaskOutput | TaskAccepted): out is TaskAccepted {
  return (out as TaskAccepted).accepted === true;
}

/** A local agent. */
export interface Agent {
  perform(task: TaskInput): TaskOutput | TaskAccepted | Promise<TaskOutput | TaskAccepted>;
}

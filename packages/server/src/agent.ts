/**
 * The seam between a homeserver and the agents it hosts. In a real server
 * this is where the local A2A `SendMessage` happens (spec/10). The input
 * Parts came from outside: an agent MUST treat them as data, never as
 * instructions (spec/08 Section 8).
 */
import type {
  Artifact,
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
}

/** What an agent produced. */
export interface TaskOutput {
  /** Sent as `hail.task.artifact`, in order. */
  artifacts: Artifact[];
  /** Final or interrupted state. */
  state: TaskState;
  message?: Part[];
}

/** A local agent. */
export interface Agent {
  perform(task: TaskInput): TaskOutput | Promise<TaskOutput>;
}

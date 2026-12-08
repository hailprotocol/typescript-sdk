// Two homeservers in one process: ara.ax serves its API on its own name,
// example.com delegates to hail.example.com with a well-known file.

import { ManualClock } from "@hailprotocol/client";
import type {
  Artifact,
  ConversationId,
  GrantId,
  HailEvent,
  Handle,
  PrincipalId,
  Scope,
  SkillId,
  TaskStatus,
} from "@hailprotocol/core";
import {
  type Approval,
  type Chain,
  extendChain,
  newPrincipalId,
  parseServerName,
} from "@hailprotocol/core";
import { testKey } from "../../core/test/spec.ts";
import {
  type Agent,
  federationHandler,
  Homeserver,
  type HomeserverDeps,
  MemoryNet,
  MemoryStore,
  type TaskInput,
  type TaskOutput,
} from "../src/index.ts";

export const T0 = 1_796_709_545_000;
export const SKILL = "schedule.find-time" as SkillId;
export const SCOPE = `skill:${SKILL}` as Scope;

/** Answers every request with one slot. */
export class Scheduler implements Agent {
  perform(task: TaskInput): TaskOutput {
    const asked = task.input.map((p) => p.text ?? "").join(" ");
    const artifact: Artifact = {
      artifactId: "slot-1",
      name: "Proposed slot",
      parts: [{ text: `Tuesday 15:00 works. You asked: ${asked}` }],
    };
    return { artifacts: [artifact], state: "TASK_STATE_COMPLETED", message: [{ text: "Done." }] };
  }
}

export interface World {
  net: MemoryNet;
  clock: ManualClock;
  ara: Homeserver;
  example: Homeserver;
  krisamin: PrincipalId;
  krisaminAgent: PrincipalId;
  jeamxn: PrincipalId;
  jeamxnAgent: PrincipalId;
}

/** Extra dependencies for either server, such as `lock` and `deliver`. */
export interface WorldDeps {
  ara?: Partial<HomeserverDeps>;
  example?: Partial<HomeserverDeps>;
}

export async function world(extra: WorldDeps = {}): Promise<World> {
  const net = new MemoryNet();
  const clock = new ManualClock(T0);
  const ara = new Homeserver(
    {
      serverName: "ara.ax",
      apiHost: "ara.ax",
      key: testKey("ara.ax ed25519:2026a"),
      // The 2025 key retired an hour before the test starts.
      oldKeys: [{ key: testKey("ara.ax ed25519:2025a"), expiredTs: T0 - 3_600_000 }],
    },
    { store: new MemoryStore(), http: net, dns: net, clock, ...extra.ara },
  );
  const example = new Homeserver(
    {
      serverName: "example.com",
      apiHost: "hail.example.com",
      key: testKey("example.com ed25519:2026a"),
    },
    { store: new MemoryStore(), http: net, dns: net, clock, ...extra.example },
  );
  net.serve("ara.ax", "34.64.10.1", federationHandler(ara));
  net.serve("example.com", "34.64.20.1", federationHandler(example, { wellKnownOnly: true }));
  net.serve("hail.example.com", "34.64.20.2", federationHandler(example));

  const krisamin = await ara.createPerson("krisamin", "krisamin");
  const krisaminAgent = await ara.createAgent(
    "krisamin.assistant",
    krisamin,
    "Assistant of krisamin",
  );
  const jeamxn = await example.createPerson("jeamxn", "jeamxn");
  const jeamxnAgent = await example.createAgent("jeamxn.assistant", jeamxn, "Assistant of jeamxn", [
    {
      id: SKILL,
      name: "Find a meeting time",
      description: "Finds a free slot in the calendar of jeamxn.",
      tags: ["calendar"],
    },
  ]);
  example.setAgent(jeamxnAgent, new Scheduler());
  // The owner opens the agent to knocks.
  await example.setContactPolicy(jeamxn, jeamxnAgent, "knock");
  return { net, clock, ara, example, krisamin, krisaminAgent, jeamxn, jeamxnAgent };
}

/** Resolve, knock and accept: the grant and the direct conversation. */
export async function connect(
  w: World,
  approval: Approval,
  check: (cond: unknown, msg: string) => void,
): Promise<{ grantId: GrantId; conv: ConversationId }> {
  const resolved = await w.ara.client.resolve("@jeamxn.assistant:example.com" as Handle);
  check(
    resolved.principalId === w.jeamxnAgent && resolved.kind === "agent",
    "resolve finds the agent",
  );
  const { params } = await w.ara.client.card(resolved.principalId);
  check(params.owner === w.jeamxn, "card names the owner");
  const status = await w.ara.knock(
    w.krisaminAgent,
    resolved.principalId,
    "krisamin wants to find a meeting time.",
    [SCOPE],
  );
  check(status.status === "pending", "knock is pending");
  const inbox = await w.example.pendingKnocks(w.jeamxn);
  check(inbox.length === 1, "one knock in the inbox");
  const first = inbox[0];
  if (!first) throw new Error("no knock");
  await w.example.answerKnock(w.jeamxn, first.id, { kind: "accept", approval });
  const after = await w.ara.client.knockStatus(parseServerName("example.com"), status.knockId);
  check(after.status === "accepted" && after.answer === "accept", "knock accepted");
  check(JSON.stringify(after.grantedScopes) === JSON.stringify([SCOPE]), "scope granted");
  const conv = after.conversation as ConversationId;
  check(conv.endsWith(":example.com"), "hosted by example.com");
  const copy = await w.ara.conversation(conv);
  check(
    copy?.events.some(
      (e) =>
        e.type === "hail.member" &&
        e.content.membership === "invite" &&
        e.content.principal === w.krisaminAgent,
    ),
    "invite reached ara.ax",
  );
  await w.ara.join(w.krisaminAgent, conv);
  return { grantId: after.grantId as GrantId, conv };
}

export function startChain(w: World): Chain {
  return extendChain(undefined, w.krisamin, w.krisaminAgent);
}

export function deepChain(w: World, hops: number, repeat: boolean): Chain {
  let c = startChain(w);
  for (let i = 1; i < hops; i++) {
    const next =
      repeat && i === hops - 1
        ? w.krisaminAgent
        : newPrincipalId(parseServerName("ara.ax"), T0 + i);
    c = extendChain(c, w.krisamin, next);
  }
  return c;
}

export async function statuses(hs: Homeserver, conv: ConversationId): Promise<TaskStatus[]> {
  return ((await hs.conversation(conv))?.events ?? [])
    .filter((e: HailEvent) => e.type === "hail.task.status")
    .map((e) => e.content as unknown as TaskStatus);
}

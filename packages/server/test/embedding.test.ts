// Draft 3 rules and the seams an embedding server plugs into: an event
// append API on the store, an injected conversation lock, an injected
// delivery queue and agents that answer later.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { encodePath } from "@hailprotocol/client";
import {
  type Artifact,
  type ConversationId,
  checkSchema,
  fromUtf8,
  HailError,
  type Handle,
  type TaskId,
} from "@hailprotocol/core";
import { testKey } from "../../core/test/spec.ts";
import {
  type Agent,
  APPROVAL_WAIT_MS,
  type Delivery,
  Homeserver,
  MemoryNet,
  MemoryStore,
  StoreConflict,
  type TaskAccepted,
  type TaskInput,
} from "../src/index.ts";
import { connect, SCOPE, SKILL, startChain, statuses, T0, type World, world } from "./world.ts";

const check = (cond: unknown, msg: string) => assert.ok(cond, msg);
const code = async (p: Promise<unknown>): Promise<string> => {
  try {
    await p;
  } catch (e) {
    assert.ok(e instanceof HailError, `not a HailError: ${String(e)}`);
    return e.code;
  }
  assert.fail("expected an error");
};
const states = async (w: World, conv: ConversationId) =>
  (await statuses(w.ara, conv)).map((s) => s.state);

async function waiting(
  w: World,
  deadlineTs?: number,
): Promise<{ conv: ConversationId; taskId: TaskId }> {
  const { grantId, conv } = await connect(w, "ask", check);
  const { taskId } = await w.ara.requestTask(w.krisaminAgent, conv, SKILL, [{ text: "x" }], {
    grantId,
    chain: startChain(w),
    ...(deadlineTs === undefined ? {} : { budget: { deadlineTs } }),
  });
  assert.deepEqual(await w.example.pendingApprovals(w.jeamxn), [taskId]);
  return { conv, taskId };
}

describe("draft 3", () => {
  it("persons start with knock, agents with owner", async () => {
    const w = await world();
    assert.equal((await w.ara.store.principal(w.krisamin))?.contactPolicy, "knock");
    assert.equal((await w.ara.store.principal(w.krisaminAgent))?.contactPolicy, "owner");
  });

  it("GET server lists the organization", async () => {
    const w = await world();
    const plain = w.ara.serverInfo();
    assert.equal(plain.organization, undefined);
    assert.equal(plain.software.version, "0.2.0");
    assert.deepEqual(checkSchema("server", plain), []);
    const net = new MemoryNet();
    const info = new Homeserver(
      {
        serverName: "example.com",
        apiHost: "hail.example.com",
        key: testKey("example.com ed25519:2026a"),
        organization: ["example.org", "example.net"],
      },
      { store: new MemoryStore(), http: net, dns: net },
    ).serverInfo();
    assert.deepEqual(info.organization, ["example.org", "example.net"]);
    assert.deepEqual(checkSchema("server", info), []);
  });

  it("a declined approval ends rejected", async () => {
    const w = await world();
    const { conv, taskId } = await waiting(w);
    await w.example.declineTask(w.jeamxn, taskId);
    assert.deepEqual(await states(w, conv), ["TASK_STATE_AUTH_REQUIRED", "TASK_STATE_REJECTED"]);
    assert.deepEqual(await w.example.pendingApprovals(w.jeamxn), []);
    assert.equal(await code(w.example.approveTask(w.jeamxn, taskId)), "HAIL_NOT_FOUND");
  });

  it("an approval wait runs out after 7 days", async () => {
    const w = await world();
    const { conv, taskId } = await waiting(w);
    w.clock.advance(APPROVAL_WAIT_MS - 1);
    assert.deepEqual(await w.example.expireApprovals(), []);
    w.clock.advance(1);
    assert.deepEqual(await w.example.expireApprovals(), [taskId]);
    assert.deepEqual(await states(w, conv), ["TASK_STATE_AUTH_REQUIRED", "TASK_STATE_FAILED"]);
    assert.deepEqual(await w.example.expireApprovals(), []);
  });

  it("an approval wait ends at the request deadline", async () => {
    const w = await world();
    const { conv, taskId } = await waiting(w, T0 + 60_000);
    w.clock.advance(59_000);
    assert.deepEqual(await w.example.expireApprovals(), []);
    w.clock.advance(1_000);
    assert.deepEqual(await w.example.expireApprovals(), [taskId]);
    assert.deepEqual(await states(w, conv), ["TASK_STATE_AUTH_REQUIRED", "TASK_STATE_FAILED"]);
  });

  it("bare A2A callers follow the order of checks", async () => {
    const w = await world();
    const url = `https://hail.example.com/_hail/a2a/v1/${encodePath(w.jeamxnAgent)}`;
    const body = new TextEncoder().encode(
      JSON.stringify({
        message: { role: "ROLE_USER", parts: [{ text: "hi" }] },
        metadata: { "https://hailprotocol.org/ext/v1": { skill: SKILL } },
      }),
    );
    const post = async (headers: Record<string, string>) => {
      const a = await w.net.send({ method: "POST", url, headers, body });
      return [a.status, (JSON.parse(fromUtf8(a.body)) as { code?: string }).code];
    };
    // knock: a bare caller cannot knock, so the skill needs a grant.
    assert.deepEqual(await post({}), [403, "HAIL_GRANT_REQUIRED"]);
    // A request that says it comes from a Hail server must carry a valid signature.
    assert.deepEqual(await post({ "hail-origin": "ara.ax" }), [401, "HAIL_UNAUTHORIZED"]);
    await w.example.setContactPolicy(w.jeamxn, w.jeamxnAgent, "open", [SKILL]);
    assert.equal((await post({}))[0], 200);
    assert.deepEqual(await post({ "hail-origin": "ara.ax" }), [401, "HAIL_UNAUTHORIZED"]);
  });
});

describe("embedding seams", () => {
  it("deliver queues inside the lock, and a worker sends later", async () => {
    const queue: Delivery[] = [];
    const locked: string[] = [];
    let inside = 0;
    const w = await world({
      ara: {
        lock: async (conversation, fn) => {
          locked.push(conversation);
          inside++;
          try {
            return await fn();
          } finally {
            inside--;
          }
        },
        deliver: async (d) => {
          assert.ok(inside > 0, "deliver runs inside the lock");
          queue.push(d);
        },
      },
    });
    await w.ara.setContactPolicy(w.krisamin, w.krisaminAgent, "knock");
    await w.example.knock(
      w.jeamxnAgent,
      (await w.example.client.resolve("@krisamin.assistant:ara.ax" as Handle)).principalId,
      "jeamxn wants to talk.",
      [SCOPE],
    );
    const [k] = await w.ara.pendingKnocks(w.krisamin);
    assert.ok(k);
    await w.ara.answerKnock(w.krisamin, k.id, { kind: "accept", approval: "auto" });
    assert.equal(queue.length, 1, "one delivery for example.com");
    const d = queue[0] as Delivery;
    assert.equal(d.server, "example.com");
    const conv = d.transaction.events?.[0]?.conversation as ConversationId;
    assert.ok(locked.includes(conv), "the lock saw the conversation");
    assert.equal(await w.example.conversation(conv), undefined, "nothing sent yet");
    const first = await w.ara.deliverNow(d);
    assert.equal((await w.example.conversation(conv))?.events.length, 3);
    // A retry with the same txnId gets the stored answer and stores nothing twice.
    assert.deepEqual(await w.ara.deliverNow(d), first);
    assert.equal((await w.example.conversation(conv))?.events.length, 3);
    assert.deepEqual(w.ara.deliveryFailures(), []);
  });

  it("an agent may answer later", async () => {
    const w = await world();
    const seen: TaskInput[] = [];
    const later: Agent = {
      perform(task: TaskInput): TaskAccepted {
        seen.push(task);
        return { accepted: true };
      },
    };
    w.example.setAgent(w.jeamxnAgent, later);
    const { grantId, conv } = await connect(w, "auto", check);
    const { taskId } = await w.ara.requestTask(w.krisaminAgent, conv, SKILL, [{ text: "x" }], {
      grantId,
      chain: startChain(w),
    });
    assert.deepEqual(await states(w, conv), ["TASK_STATE_WORKING"]);
    assert.equal(seen[0]?.conversation, conv);
    assert.equal(seen[0]?.taskId, taskId);
    const artifact: Artifact = { artifactId: "slot-1", parts: [{ text: "Tuesday 15:00" }] };
    await w.example.reportTask(conv, taskId, {
      artifacts: [artifact],
      state: "TASK_STATE_COMPLETED",
    });
    assert.deepEqual(await states(w, conv), ["TASK_STATE_WORKING", "TASK_STATE_COMPLETED"]);
    const copy = await w.ara.conversation(conv);
    assert.ok(copy?.events.some((e) => e.type === "hail.task.artifact"));
    assert.equal(copy?.tasks[taskId]?.state, "TASK_STATE_COMPLETED");
    assert.equal(
      await code(w.example.reportTask(conv, taskId, { artifacts: [], state: "TASK_STATE_FAILED" })),
      "HAIL_BAD_EVENT",
    );
    // Only the server of the performer reports.
    assert.equal(
      await code(w.ara.reportTask(conv, taskId, { artifacts: [], state: "TASK_STATE_FAILED" })),
      "HAIL_FORBIDDEN",
    );
  });

  it("the memory store refuses an append at a taken depth and reads ranges", async () => {
    const w = await world();
    const { conv } = await connect(w, "auto", check);
    const store = w.example.store;
    const all = (await store.conversation(conv))?.events ?? [];
    assert.ok(all.length >= 4);
    await assert.rejects(
      store.appendEvents(conv, [all[0] as never], all.length - 1),
      StoreConflict,
    );
    await assert.rejects(
      store.appendEvents(conv, [all[0] as never], all.length + 1),
      StoreConflict,
    );
    const part = await store.events(conv, 1, 2);
    assert.deepEqual(
      part.map((e) => e.depth),
      [1, 2],
    );
    assert.equal((await store.events(conv, all.length, 10)).length, 0);
  });
});

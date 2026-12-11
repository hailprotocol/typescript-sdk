// One direct conversation per pair: an accepted knock reuses the live one of
// the pair whichever side started, and two that already exist merge with a
// tombstone whose reason is "merged" (spec/06 Section 1.1, spec/08 Section 3).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  type ConversationId,
  type GrantId,
  HailError,
  type Opaque,
  type PrincipalId,
  parseServerName,
  type Scope,
} from "@hailprotocol/core";
import { type Agent, MemoryStore, mergedInto, type TaskInput } from "../src/index.ts";
import { connect, SKILL, statuses, type World, world } from "./world.ts";

const check = (cond: unknown, msg: string) => assert.ok(cond, msg);
const NOTES = "skill:notes.read" as Scope;

class Notes implements Agent {
  perform(task: TaskInput) {
    return {
      artifacts: [
        { artifactId: "n-1", name: "Notes", parts: [{ text: `Notes for ${task.requester}` }] },
      ],
      state: "TASK_STATE_COMPLETED" as const,
    };
  }
}

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    assert.ok(e instanceof HailError, `not a HailError: ${String(e)}`);
    return e.code;
  }
  assert.fail("expected an error");
}

/** A store that does not find direct conversations by pair, like a server from before draft 5. */
class OldStore extends MemoryStore {
  blindCalls = Number.POSITIVE_INFINITY;
  override async directsOf(a: PrincipalId, b: PrincipalId) {
    if (this.blindCalls > 0) {
      this.blindCalls -= 1;
      return [];
    }
    return super.directsOf(a, b);
  }
}

/** jeamxn's agent knocks krisamin's agent and krisamin accepts. */
async function knockBack(
  w: World,
): Promise<{ knockId: Opaque; grantId: GrantId; conv: ConversationId }> {
  await w.ara.setContactPolicy(w.krisamin, w.krisaminAgent, "knock");
  const sent = await w.example.knock(w.jeamxnAgent, w.krisaminAgent, "jeamxn wants notes.", [
    NOTES,
  ]);
  const inbox = await w.ara.pendingKnocks(w.krisamin);
  const first = inbox[0];
  if (!first) throw new Error("no knock");
  await w.ara.answerKnock(w.krisamin, first.id, { kind: "accept" });
  const status = await w.example.client.knockStatus(parseServerName("ara.ax"), sent.knockId);
  assert.equal(status.status, "accepted");
  return {
    knockId: sent.knockId,
    grantId: status.grantId as GrantId,
    conv: status.conversation as ConversationId,
  };
}

function mergedLog() {
  const log: [ConversationId, ConversationId][] = [];
  return {
    log,
    onMerged: async (merged: ConversationId, successor: ConversationId) => {
      log.push([merged, successor]);
    },
  };
}

async function tombstone(w: World, conv: ConversationId) {
  return (await w.ara.conversation(conv))?.events.find(
    (e) => e.type === "hail.conversation.tombstone",
  );
}

describe("one direct conversation per pair", () => {
  it("a knock back reuses the conversation of the first knock, and both grants stay", async () => {
    const w = await world();
    const first = await connect(w, "auto", check);
    w.clock.advance(1000);
    const back = await knockBack(w);
    assert.equal(back.conv, first.conv, "the accepted knock names the live conversation");
    assert.ok(await w.example.store.grant(first.grantId), "the first grant lives");
    assert.ok(await w.ara.store.grant(back.grantId), "the second grant lives");
    assert.equal((await w.ara.store.grant(back.grantId))?.grant.grantee, w.jeamxnAgent);
    assert.deepEqual(await w.ara.store.directsOf(w.krisaminAgent, w.jeamxnAgent), [first.conv]);
    assert.deepEqual(await w.example.store.directsOf(w.jeamxnAgent, w.krisaminAgent), [first.conv]);
    await w.example.sendText(w.jeamxnAgent, first.conv, "Back on the same line.");
    const copy = await w.ara.conversation(first.conv);
    assert.deepEqual(copy?.events.at(-1)?.content, { parts: [{ text: "Back on the same line." }] });
  });

  it("two conversations from before draft 5 merge into the earlier one", async () => {
    const old = new OldStore();
    const araLog = mergedLog();
    const exLog = mergedLog();
    const w = await world({
      ara: { store: old, onMerged: araLog.onMerged },
      example: { onMerged: exLog.onMerged },
    });
    const first = await connect(w, "auto", check);
    await w.ara.sendText(w.krisaminAgent, first.conv, "In the first one.");
    w.clock.advance(1000);
    const back = await knockBack(w);
    assert.notEqual(back.conv, first.conv, "the old store made a second conversation");
    assert.ok(back.conv.endsWith(":ara.ax"));
    await w.example.join(w.jeamxnAgent, back.conv);
    await w.ara.sendText(w.krisaminAgent, back.conv, "In the second one.");

    old.blindCalls = 0;
    const r = await w.ara.mergeDirects(w.krisaminAgent, w.jeamxnAgent);
    assert.deepEqual(r, { survivor: first.conv, merged: [back.conv], waiting: [] });
    const t = await tombstone(w, back.conv);
    assert.equal(t?.sender, w.krisaminAgent, "the creator posts the tombstone");
    assert.deepEqual(t?.content, { successor: first.conv, reason: "merged" });
    const exCopy = await w.example.conversation(back.conv);
    assert.ok(exCopy && mergedInto(exCopy) === first.conv, "the participant copy has it too");
    assert.deepEqual(araLog.log, [[back.conv, first.conv]], "the host is told");
    assert.deepEqual(exLog.log, [[back.conv, first.conv]], "the participant is told");
    // Nothing more goes into the merged conversation; the events stay.
    assert.equal(await code(w.ara.sendText(w.krisaminAgent, back.conv, "late")), "HAIL_FORBIDDEN");
    assert.equal(
      await code(w.example.sendText(w.jeamxnAgent, back.conv, "late")),
      "HAIL_FORBIDDEN",
    );
    const texts = (exCopy?.events ?? []).filter((e) => e.type === "hail.message");
    assert.equal(texts.length, 1, "the message of the merged conversation stays");
    // Both grants live; the old knock names the survivor.
    assert.ok(await w.ara.store.grant(back.grantId));
    assert.ok(await w.example.store.grant(first.grantId));
    const status = await w.example.client.knockStatus(parseServerName("ara.ax"), back.knockId);
    assert.equal(status.conversation, first.conv);
    // A second run changes nothing.
    assert.deepEqual(await w.ara.mergeDirects(w.jeamxnAgent, w.krisaminAgent), {
      survivor: first.conv,
      merged: [],
      waiting: [],
    });
    assert.equal(araLog.log.length, 1);
  });

  it("a merge waits for a running task, then finishes when it ends", async () => {
    const old = new OldStore();
    const w = await world({ example: { store: old } });
    const back = await knockBack(w);
    assert.ok(back.conv.endsWith(":ara.ax"));
    await w.example.join(w.jeamxnAgent, back.conv);
    w.clock.advance(1000);
    const later = await connect(w, "ask", check);
    assert.notEqual(later.conv, back.conv);
    const { taskId } = await w.ara.requestTask(
      w.krisaminAgent,
      later.conv,
      SKILL,
      [{ text: "Tuesday?" }],
      { grantId: later.grantId },
    );
    assert.equal((await statuses(w.example, later.conv)).at(-1)?.state, "TASK_STATE_AUTH_REQUIRED");

    old.blindCalls = 0;
    const r = await w.example.mergeDirects(w.jeamxnAgent, w.krisaminAgent);
    assert.deepEqual(r, { survivor: back.conv, merged: [], waiting: [later.conv] });
    assert.equal((await w.example.store.merge(later.conv))?.state, "waiting");
    assert.equal(await tombstone(w, later.conv), undefined);

    await w.example.approveTask(w.jeamxn, taskId);
    assert.equal((await statuses(w.ara, later.conv)).at(-1)?.state, "TASK_STATE_COMPLETED");
    assert.equal((await w.example.store.merge(later.conv))?.state, "done");
    assert.deepEqual((await tombstone(w, later.conv))?.content, {
      successor: back.conv,
      reason: "merged",
    });
  });

  it("a second conversation made in a race merges on its own", async () => {
    const old = new OldStore();
    const w = await world({ example: { store: old } });
    old.blindCalls = 0;
    const back = await knockBack(w);
    await w.example.join(w.jeamxnAgent, back.conv);
    w.clock.advance(1000);
    const sent = await w.ara.knock(w.krisaminAgent, w.jeamxnAgent, "again", [
      `skill:${SKILL}` as Scope,
    ]);
    const inbox = await w.example.pendingKnocks(w.jeamxn);
    const k = inbox[0];
    if (!k) throw new Error("no knock");
    old.blindCalls = 1;
    await w.example.answerKnock(w.jeamxn, k.id, { kind: "accept" });
    const made = (await w.example.store.directsOf(w.jeamxnAgent, w.krisaminAgent)).find((c) =>
      c.endsWith(":example.com"),
    );
    assert.ok(made, "the blind lookup made a second conversation");
    const copy = await w.example.conversation(made);
    assert.ok(copy && mergedInto(copy) === back.conv, "it was merged right away");
    const status = await w.ara.client.knockStatus(parseServerName("example.com"), sent.knockId);
    assert.equal(status.conversation, back.conv, "the knock names the survivor");
  });

  it("only the creator tombstones a direct conversation", async () => {
    const w = await world();
    const first = await connect(w, "auto", check);
    assert.equal(
      await code(
        w.ara.sendEvent(w.krisaminAgent, first.conv, "hail.conversation.tombstone", {
          successor: first.conv.replace("example.com", "ara.ax"),
          reason: "merged",
        }),
      ),
      "HAIL_FORBIDDEN",
    );
  });

  it("a performer that does not host the conversation checks the grant and runs the task", async () => {
    const w = await world();
    const first = await connect(w, "auto", check);
    w.ara.setAgent(w.krisaminAgent, new Notes());
    const back = await knockBack(w);
    assert.equal(back.conv, first.conv);
    assert.ok(first.conv.endsWith(":example.com"), "example.com hosts, ara.ax performs");
    const ok = await w.example.requestTask(
      w.jeamxnAgent,
      first.conv,
      "notes.read" as never,
      [{ text: "Monday" }],
      { grantId: back.grantId },
    );
    const done = (await statuses(w.example, first.conv)).filter((s) => s.taskId === ok.taskId);
    assert.deepEqual(
      done.map((s) => s.state),
      ["TASK_STATE_WORKING", "TASK_STATE_COMPLETED"],
    );
    const art = (await w.example.conversation(first.conv))?.events.findLast(
      (e) => e.type === "hail.task.artifact",
    );
    assert.equal(art?.sender, w.krisaminAgent);

    const no = await w.example.requestTask(w.jeamxnAgent, first.conv, "files.delete" as never, [
      { text: "all" },
    ]);
    const rejected = (await statuses(w.example, first.conv)).filter((s) => s.taskId === no.taskId);
    assert.deepEqual(
      rejected.map((s) => s.state),
      ["TASK_STATE_REJECTED"],
    );
    assert.match(JSON.stringify(rejected[0]?.message), /HAIL_GRANT_REQUIRED/);
  });
});

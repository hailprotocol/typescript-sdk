import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { type DiscoveryError, encodePath } from "@hailprotocol/client";
import {
  checkSchema,
  FEDERATION_PREFIX,
  fromUtf8,
  HailError,
  type JsonObject,
  type PrincipalId,
  parseServerName,
  type TaskId,
} from "@hailprotocol/core";
import { signRequest } from "@hailprotocol/signature";
import { testKey } from "../../core/test/spec.ts";
import { federationHandler } from "../src/index.ts";
import {
  connect,
  deepChain,
  SCOPE,
  SKILL,
  startChain,
  statuses,
  T0,
  type World,
  world,
} from "./world.ts";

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

const RESOLVE = `https://hail.example.com${FEDERATION_PREFIX}/resolve/${encodePath("@jeamxn.assistant:example.com")}`;

async function raw(
  w: World,
  method: string,
  url: string,
  headers: Record<string, string> = {},
  body = "",
) {
  const answer = await w.net.send({ method, url, headers, body: new TextEncoder().encode(body) });
  const text = fromUtf8(answer.body);
  return { status: answer.status, text, code: (JSON.parse(text) as { code?: string }).code };
}

function signedResolve(
  w: World,
  keyName: string,
  destination: string,
  nonce: string,
): Record<string, string> {
  const now = Math.floor(w.clock.nowMs() / 1000);
  return {
    ...signRequest({ method: "GET", targetUri: RESOLVE, destination }, testKey(keyName), {
      created: now,
      expires: now + 300,
      nonce,
    }),
  };
}

describe("two homeservers", () => {
  it("knock, grant and a task with owner approval", async () => {
    const w = await world();
    const { grantId, conv } = await connect(w, "ask", check);
    // Discovery went through the well-known file of example.com.
    const target = await w.ara.client.discovery.locate(parseServerName("example.com"));
    assert.equal(target.host, "hail.example.com");
    assert.ok(w.net.log().includes("GET https://example.com/.well-known/hail/server"));

    await w.ara.sendText(w.krisaminAgent, conv, "Hello from krisamin's assistant.");
    const { taskId } = await w.ara.requestTask(
      w.krisaminAgent,
      conv,
      SKILL,
      [{ text: "30 minutes next Tuesday afternoon." }],
      {
        grantId,
        chain: startChain(w),
      },
    );
    // The grant says ask: the task waits for jeamxn.
    const st = await statuses(w.ara, conv);
    assert.equal(st.length, 1);
    assert.equal(st[0]?.state, "TASK_STATE_AUTH_REQUIRED");
    assert.equal(st[0]?.reason, "ownerApproval");
    assert.deepEqual(await w.example.pendingApprovals(w.jeamxn), [taskId]);
    // Nobody else can approve.
    assert.equal(await code(w.example.approveTask(w.jeamxnAgent, taskId)), "HAIL_FORBIDDEN");
    await w.example.approveTask(w.jeamxn, taskId);

    assert.deepEqual(
      (await statuses(w.ara, conv)).map((s) => s.state),
      ["TASK_STATE_AUTH_REQUIRED", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED"],
    );
    const host = await w.example.conversation(conv);
    const copy = await w.ara.conversation(conv);
    assert.ok(host && copy);
    assert.deepEqual(copy.events, host.events, "participant copy equals the host log");
    const artifact = copy.events.find((e) => e.type === "hail.task.artifact");
    assert.ok(artifact);
    const part = ((artifact.content.artifact as JsonObject).parts as JsonObject[])[0];
    assert.ok(String(part?.text).startsWith("Tuesday 15:00"));
    assert.equal(host.tasks[taskId]?.state, "TASK_STATE_COMPLETED");
    // Depths have no gaps and every event matches the schema.
    copy.events.forEach((ev, i) => {
      assert.equal(ev.depth, i);
      assert.deepEqual(checkSchema("event", ev), []);
    });
    assert.deepEqual(w.ara.deliveryFailures(), []);
    assert.deepEqual(w.example.deliveryFailures(), []);
    // The history endpoint pages the same log.
    const page = await w.ara.client.events(conv, 0, 3);
    assert.equal(page.events.length, 3);
    assert.equal(page.next, 3);
    const state = await w.ara.client.state(conv);
    assert.equal(state.depth, host.events.length - 1);
  });

  it("an auto grant runs at once and a terminal state is final", async () => {
    const w = await world();
    const { grantId, conv } = await connect(w, "auto", check);
    const { taskId } = await w.ara.requestTask(
      w.krisaminAgent,
      conv,
      SKILL,
      [{ text: "Friday?" }],
      { grantId, chain: startChain(w) },
    );
    assert.deepEqual(
      (await statuses(w.ara, conv)).map((s) => s.state),
      ["TASK_STATE_WORKING", "TASK_STATE_COMPLETED"],
    );
    // Only the performer may report, and not after a terminal state.
    const late = { taskId, state: "TASK_STATE_WORKING" };
    assert.equal(
      await code(w.ara.sendEvent(w.krisaminAgent, conv, "hail.task.status", late)),
      "HAIL_FORBIDDEN",
    );
  });
});

describe("negative", () => {
  it("broken signature, nonce replay, expired key and another Destination answer 401", async () => {
    const w = await world();
    const ok = signedResolve(w, "ara.ax ed25519:2026a", "example.com", "nonce-baseline-0001");
    assert.equal((await raw(w, "GET", RESOLVE, ok)).status, 200);

    const replay = await raw(w, "GET", RESOLVE, ok);
    assert.deepEqual([replay.status, replay.code], [401, "HAIL_UNAUTHORIZED"]);
    assert.match(replay.text, /step 5/);

    const broken = signedResolve(w, "ara.ax ed25519:2026a", "example.com", "nonce-broken-00001");
    const sig = broken.Signature as string;
    broken.Signature = sig.slice(0, 8) + (sig[8] === "A" ? "B" : "A") + sig.slice(9);
    const b = await raw(w, "GET", RESOLVE, broken);
    assert.deepEqual([b.status, b.code], [401, "HAIL_UNAUTHORIZED"]);
    assert.match(b.text, /step 8/);

    const expired = await raw(
      w,
      "GET",
      RESOLVE,
      signedResolve(w, "ara.ax ed25519:2025a", "example.com", "nonce-oldkey-00001"),
    );
    assert.deepEqual([expired.status, expired.code], [401, "HAIL_UNAUTHORIZED"]);
    assert.match(expired.text, /step 7/);

    const wrong = await raw(
      w,
      "GET",
      RESOLVE,
      signedResolve(w, "ara.ax ed25519:2026a", "example.org", "nonce-dest-0000001"),
    );
    assert.deepEqual([wrong.status, wrong.code], [401, "HAIL_UNAUTHORIZED"]);
    assert.match(wrong.text, /step 3/);

    // A forged request with someone else's nonce did not burn it.
    const again = signedResolve(w, "ara.ax ed25519:2026a", "example.com", "nonce-broken-00001");
    assert.equal((await raw(w, "GET", RESOLVE, again)).status, 200);
  });

  it("owner policy hides the agent with the same 404 as a missing one", async () => {
    const w = await world();
    const hidden = await w.example.createAgent("jeamxn.private", w.jeamxn, "Private assistant");
    const e1 = await w.ara.client
      .resolve("@jeamxn.private:example.com" as never)
      .catch((e: HailError) => e);
    const e2 = await w.ara.client
      .resolve("@nobody:example.com" as never)
      .catch((e: HailError) => e);
    assert.ok(e1 instanceof HailError && e2 instanceof HailError);
    assert.deepEqual([e1.code, e1.status, e1.message], [e2.code, e2.status, e2.message]);
    assert.equal(e1.code, "HAIL_NOT_FOUND");
    assert.equal(
      await code(w.ara.knock(w.krisaminAgent, hidden, "hello", [SCOPE])),
      "HAIL_NOT_FOUND",
    );
    // The card is hidden too, signed or not.
    const card = await raw(
      w,
      "GET",
      `https://hail.example.com${FEDERATION_PREFIX}/principals/${encodePath(hidden)}/card`,
    );
    assert.equal(card.status, 404);
  });

  it("a chain of five hops and a via loop answer HAIL_CHAIN_TOO_DEEP", async () => {
    const w = await world();
    const { grantId, conv } = await connect(w, "auto", check);
    const ask = (hops: number, repeat: boolean) =>
      w.ara.requestTask(w.krisaminAgent, conv, SKILL, [{ text: "x" }], {
        grantId,
        chain: deepChain(w, hops, repeat),
      });
    await ask(4, false);
    assert.equal(await code(ask(5, false)), "HAIL_CHAIN_TOO_DEEP");
    assert.equal(await code(ask(3, true)), "HAIL_CHAIN_TOO_DEEP");
  });

  it("a task request names a performer the host checks (spec/07 Section 5)", async () => {
    const w = await world();
    const { grantId, conv } = await connect(w, "auto", check);
    const ask = (performer: PrincipalId | null) =>
      w.ara.requestTask(w.krisaminAgent, conv, SKILL, [{ text: "x" }], {
        grantId,
        chain: startChain(w),
        performer,
      });
    assert.equal(await code(ask(w.krisaminAgent)), "HAIL_BAD_EVENT");
    assert.equal(await code(ask(w.jeamxn)), "HAIL_BAD_EVENT");
    await ask(w.jeamxnAgent);
    // Direct: the other member performs.
    await ask(null);
    const hosted = await w.example.conversation(conv);
    const named = (hosted?.events ?? [])
      .filter((e) => e.type === "hail.task.request")
      .map((e) => (e.content as { performer?: string }).performer);
    assert.deepEqual(named, [w.jeamxnAgent, undefined]);
    const done = (await statuses(w.example, conv)).filter(
      (s) => s.state === "TASK_STATE_COMPLETED",
    ).length;
    assert.equal(done, 2);
  });

  it("a revoked grant stops tasks but not messages", async () => {
    const w = await world();
    const { grantId, conv } = await connect(w, "auto", check);
    await w.example.revokeGrant(w.jeamxn, grantId);
    assert.equal(
      await code(
        w.ara.requestTask(w.krisaminAgent, conv, SKILL, [{ text: "x" }], {
          grantId,
          chain: startChain(w),
        }),
      ),
      "HAIL_GRANT_REQUIRED",
    );
    await w.ara.sendText(w.krisaminAgent, conv, "ok, no more tasks");
    // Only the issuer may revoke.
    assert.equal(await code(w.example.revokeGrant(w.jeamxnAgent, grantId)), "HAIL_FORBIDDEN");
  });

  it("revoking cancels a waiting task", async () => {
    const w = await world();
    const { grantId, conv } = await connect(w, "ask", check);
    await w.ara.requestTask(w.krisaminAgent, conv, SKILL, [{ text: "x" }], {
      grantId,
      chain: startChain(w),
    });
    await w.example.revokeGrant(w.jeamxn, grantId);
    assert.deepEqual(
      (await statuses(w.ara, conv)).map((s) => s.state),
      ["TASK_STATE_AUTH_REQUIRED", "TASK_STATE_CANCELED"],
    );
  });

  it("a blocked sender is dropped silently", async () => {
    const w = await world();
    const { conv } = await connect(w, "auto", check);
    const before = (await w.example.conversation(conv))?.events.length;
    await w.example.block(w.jeamxn, { principal: w.krisaminAgent });
    // The sender sees a normal success with an event ID.
    const id = await w.ara.sendText(w.krisaminAgent, conv, "are you there?");
    assert.match(id, /^\$[A-Za-z0-9_-]{43}$/);
    const host = await w.example.conversation(conv);
    assert.equal(host?.events.length, before, "nothing was stored");
    assert.ok(!host?.events.some((e) => e.eventId === id));
    // A new knock is answered pending, then declined, never "blocked".
    const status = await w.ara.knock(w.krisaminAgent, w.jeamxnAgent, "again", [SCOPE]);
    assert.equal(status.status, "pending");
    const later = await w.ara.client.knockStatus(parseServerName("example.com"), status.knockId);
    assert.deepEqual([later.status, later.answer], ["declined", "decline"]);
    assert.deepEqual(await w.example.pendingKnocks(w.jeamxn), []);
  });

  it("thirty automatic turns, then HAIL_BUDGET_EXCEEDED", async () => {
    const w = await world();
    const { conv } = await connect(w, "auto", check);
    for (let i = 0; i < 30; i++) await w.ara.sendText(w.krisaminAgent, conv, `turn ${i}`);
    assert.equal(
      await code(w.ara.sendText(w.krisaminAgent, conv, "turn 31")),
      "HAIL_BUDGET_EXCEEDED",
    );
  });

  it("knock rate limit and unsigned requests", async () => {
    const w = await world();
    for (let i = 0; i < 3; i++) await w.ara.knock(w.krisaminAgent, w.jeamxnAgent, "hello", [SCOPE]);
    assert.equal(
      await code(w.ara.knock(w.krisaminAgent, w.jeamxnAgent, "hello", [SCOPE])),
      "HAIL_RATE_LIMITED",
    );
    w.clock.advance(24 * 3_600_000 + 1);
    await w.ara.knock(w.krisaminAgent, w.jeamxnAgent, "hello", [SCOPE]);
    const unsigned = await raw(w, "GET", RESOLVE);
    assert.deepEqual([unsigned.status, unsigned.code], [401, "HAIL_UNAUTHORIZED"]);
    assert.equal(
      (await raw(w, "GET", `https://hail.example.com${FEDERATION_PREFIX}/server`)).status,
      200,
    );
  });

  it("discovery refuses private addresses and falls back to SRV", async () => {
    const w = await world();
    w.net.setAddress("internal.example", "10.0.0.5");
    await assert.rejects(
      w.ara.client.serverInfo(parseServerName("internal.example")),
      (e: DiscoveryError) => e.nonPublic,
    );
    w.net.setAddress("v6.example", "fd00::1");
    await assert.rejects(
      w.ara.client.serverInfo(parseServerName("v6.example")),
      (e: DiscoveryError) => e.nonPublic,
    );
    w.net.serve("api.srv.example:8448", "34.64.30.2", federationHandler(w.example));
    w.net.setAddress("srv.example", "34.64.30.1");
    w.net.setSrv(
      "_hail._tcp.srv.example",
      [{ priority: 10, weight: 5, port: 8448, target: "api.srv.example" }],
      7200,
    );
    const target = await w.ara.client.discovery.locate(parseServerName("srv.example"));
    assert.deepEqual([target.host, target.port, target.via], ["api.srv.example", 8448, "srv"]);
  });

  it("a proposed event with a broken origin signature is refused", async () => {
    const w = await world();
    const { conv } = await connect(w, "auto", check);
    const real = (await w.ara.conversation(conv))?.events.at(-1);
    assert.ok(real);
    const forged = structuredClone(real);
    delete forged.depth;
    delete forged.eventId;
    if (forged.signatures) delete forged.signatures.host;
    forged.originTs = T0 + 5;
    forged.hashes = { sha256: (await import("@hailprotocol/core")).contentHash(forged) };
    const result = await w.ara.client.send(parseServerName("example.com"), "forged-1", {
      origin: parseServerName("ara.ax"),
      originTs: T0,
      events: [forged],
    });
    const first = result.results[0];
    assert.ok(first && "error" in first);
    assert.equal(first.error.code, "HAIL_BAD_EVENT");
    assert.match(first.error.message, /origin signature does not verify/);
  });
});

export type { TaskId };

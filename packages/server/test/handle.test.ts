// Handle renames: the old handle is reserved and answers 410, peers get a
// signed handle update, and everything stays keyed by the principal ID
// (spec/02 Section 3, spec/04 Section 2, spec/09 Section 6).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { encodePath } from "@hailprotocol/client";
import {
  FEDERATION_PREFIX,
  fromUtf8,
  HailError,
  type Handle,
  type HandleUpdate,
  type PrincipalId,
  type ServerName,
  utf8,
} from "@hailprotocol/core";
import { signRequest } from "@hailprotocol/signature";
import { testKey } from "../../core/test/spec.ts";
import { MemoryStore, MOVED_HANDLE_MS } from "../src/index.ts";
import { connect, type World, world } from "./world.ts";

const check = (cond: unknown, msg: string) => assert.ok(cond, msg);
const OLD = "@krisamin.assistant:ara.ax" as Handle;
const NEW = "@krisamin.helper:ara.ax" as Handle;

async function failure(p: Promise<unknown>): Promise<HailError> {
  try {
    await p;
  } catch (e) {
    assert.ok(e instanceof HailError, `not a HailError: ${String(e)}`);
    return e;
  }
  assert.fail("expected an error");
}

let nonce = 0;

/** Sends a handle update to example.com, signed with `keyName`. */
async function postUpdate(
  w: World,
  keyName: string,
  pathPrincipal: string,
  body: unknown,
): Promise<{ status: number; code: string | undefined; text: string }> {
  const url = `https://hail.example.com${FEDERATION_PREFIX}/principals/${encodePath(pathPrincipal)}/handle`;
  const bytes = utf8(JSON.stringify(body));
  const now = Math.floor(w.clock.nowMs() / 1000);
  nonce += 1;
  const headers = {
    "Content-Type": "application/json",
    ...signRequest(
      { method: "POST", targetUri: url, body: bytes, destination: "example.com" as ServerName },
      testKey(keyName),
      { created: now, expires: now + 300, nonce: `nonce-handle-${String(nonce).padStart(6, "0")}` },
    ),
  };
  const answer = await w.net.send({ method: "POST", url, headers, body: bytes });
  const text = fromUtf8(answer.body);
  return { status: answer.status, text, code: (JSON.parse(text) as { code?: string }).code };
}

function update(w: World, over: Partial<HandleUpdate> = {}): HandleUpdate {
  return {
    principalId: w.krisaminAgent,
    handle: NEW,
    previousHandle: OLD,
    changedTs: w.clock.nowMs(),
    ...over,
  };
}

describe("handle rename", () => {
  it("a peer that holds the principal gets the new handle and keeps every right", async () => {
    const w = await world();
    const { grantId, conv } = await connect(w, "auto", check);
    assert.equal(await w.example.handleOf(w.krisaminAgent), OLD, "learned from the card");
    w.clock.advance(1000);

    const sent = await w.ara.renameHandle(w.krisaminAgent, "krisamin.helper");
    assert.deepEqual(sent, {
      principalId: w.krisaminAgent,
      handle: NEW,
      previousHandle: OLD,
      changedTs: w.clock.nowMs(),
    });
    assert.deepEqual(w.ara.deliveryFailures(), []);
    assert.equal(await w.example.handleOf(w.krisaminAgent), NEW);
    // Grants and membership are keyed by the principal ID and did not move.
    assert.equal((await w.example.store.grant(grantId))?.grant.grantee, w.krisaminAgent);
    await w.ara.sendText(w.krisaminAgent, conv, "still here");
    const host = await w.example.conversation(conv);
    check(
      host?.events.some(
        (e) =>
          e.sender === w.krisaminAgent &&
          JSON.stringify(e.content.parts) === JSON.stringify([{ text: "still here" }]),
      ),
      "the renamed agent still sends",
    );
  });

  it("resolve on the old handle answers 410 with the new handle for 90 days", async () => {
    const w = await world();
    await connect(w, "auto", check);
    await w.ara.renameHandle(w.krisaminAgent, "krisamin.helper");

    const moved = await failure(w.example.client.resolve(OLD));
    assert.deepEqual([moved.code, moved.status, moved.handle], ["HAIL_HANDLE_MOVED", 410, NEW]);
    assert.match(moved.message, /krisamin\.helper/);
    const now = await w.example.client.resolve(NEW);
    assert.equal(now.principalId, w.krisaminAgent);

    // Reserved: nobody else gets the old handle, the same principal may take it back.
    assert.equal(
      (await failure(w.ara.createAgent("krisamin.assistant", w.krisamin, "Another"))).code,
      "HAIL_BAD_REQUEST",
    );
    w.clock.advance(MOVED_HANDLE_MS);
    assert.equal((await failure(w.example.client.resolve(OLD))).code, "HAIL_NOT_FOUND");
    const other = await w.ara.createAgent("krisamin.assistant", w.krisamin, "Another");
    assert.notEqual(other, w.krisaminAgent);
  });

  it("a moved handle of a hidden principal answers the same 404 as a missing one", async () => {
    const w = await world();
    const hidden = await w.ara.createAgent("krisamin.private", w.krisamin, "Private");
    await w.ara.renameHandle(hidden, "krisamin.quiet");
    const a = await failure(w.example.client.resolve("@krisamin.private:ara.ax" as Handle));
    const b = await failure(w.example.client.resolve("@nobody:ara.ax" as Handle));
    assert.deepEqual([a.code, a.status, a.message], [b.code, b.status, b.message]);
    assert.equal(a.code, "HAIL_NOT_FOUND");
    assert.equal(a.handle, undefined);
  });

  it("the client does not cache a moved answer and forgets renamed handles", async () => {
    const w = await world();
    await connect(w, "auto", check);
    const first = await w.example.client.resolve(OLD);
    assert.equal(first.principalId, w.krisaminAgent);
    await w.ara.renameHandle(w.krisaminAgent, "krisamin.helper");
    // The handle update dropped the cached answer of the old handle.
    assert.equal((await failure(w.example.client.resolve(OLD))).code, "HAIL_HANDLE_MOVED");
    assert.equal((await failure(w.example.client.resolve(OLD))).code, "HAIL_HANDLE_MOVED");
  });

  it("a moved answer that points to another server, or answers about another principal, is refused", async () => {
    const w = await world();
    const answers: Record<string, { status: number; body: unknown }> = {
      "/_hail/federation/v1/resolve/%40moved%3Aother.example.com": {
        status: 410,
        body: { code: "HAIL_HANDLE_MOVED", message: "moved", handle: "@krisamin:ara.ax" },
      },
      "/_hail/federation/v1/resolve/%40taken%3Aother.example.com": {
        status: 200,
        body: {
          handle: "@taken:other.example.com",
          handleChangedTs: 1,
          principalId: w.krisamin,
          kind: "person",
          cardUrl: "https://ara.ax/x",
        },
      },
    };
    w.net.serve("other.example.com", "34.64.30.1", async (request) => {
      const a = answers[new URL(request.url).pathname] ?? {
        status: 404,
        body: { code: "HAIL_NOT_FOUND", message: "Not found" },
      };
      return new Response(JSON.stringify(a.body), {
        status: a.status,
        headers: { "content-type": "application/json" },
      });
    });
    const moved = await failure(w.ara.client.resolve("@moved:other.example.com" as Handle));
    assert.deepEqual([moved.code, moved.handle], ["HAIL_NOT_FOUND", undefined]);
    await assert.rejects(
      w.ara.client.resolve("@taken:other.example.com" as Handle),
      /another principal/,
    );
  });

  it("a rename reaches only servers that hold the principal, through deliverHandle", async () => {
    const queued: [ServerName, HandleUpdate][] = [];
    const w = await world({
      ara: {
        deliverHandle: async (server, u) => {
          queued.push([server, u]);
        },
      },
    });
    const lonely = await w.ara.createAgent("krisamin.lonely", w.krisamin, "Lonely");
    await w.ara.renameHandle(lonely, "krisamin.alone");
    assert.deepEqual(queued, []);
    await connect(w, "auto", check);
    const u = await w.ara.renameHandle(w.krisaminAgent, "krisamin.helper");
    assert.deepEqual(queued, [["example.com", u]]);
    // Queued, not sent: example.com still shows the old handle until the worker runs.
    assert.equal(await w.example.handleOf(w.krisaminAgent), OLD);
    await w.ara.deliverHandleNow("example.com" as ServerName, u);
    assert.equal(await w.example.handleOf(w.krisaminAgent), NEW);
  });

  it("a server that missed the update catches up from the card", async () => {
    const w = await world({ ara: { deliverHandle: async () => {} } });
    await connect(w, "auto", check);
    await w.ara.renameHandle(w.krisaminAgent, "krisamin.helper");
    assert.equal(await w.example.handleOf(w.krisaminAgent), OLD);
    w.clock.advance(1000);
    const { params } = await w.example.peerCard(w.krisaminAgent);
    assert.equal(params.principalId, w.krisaminAgent);
    assert.equal(await w.example.handleOf(w.krisaminAgent), NEW);
    // A late update with the old time does not roll it back.
    await w.ara.renameHandle(w.krisaminAgent, "krisamin.assistant");
    w.clock.advance(1000);
    const late = await postUpdate(
      w,
      "ara.ax ed25519:2026a",
      w.krisaminAgent,
      update(w, { handle: NEW, previousHandle: OLD, changedTs: w.clock.nowMs() - 5000 }),
    );
    assert.equal(late.status, 200);
    assert.equal(await w.example.handleOf(w.krisaminAgent), NEW);
  });

  it("a card read just before a rename does not hide the update, whatever the reader's clock", async () => {
    const queued: [ServerName, HandleUpdate][] = [];
    const w = await world({
      ara: {
        deliverHandle: async (server, u) => {
          queued.push([server, u]);
        },
      },
    });
    await connect(w, "auto", check);
    // example.com misses the first rename and catches up from the card.
    const first = await w.ara.renameHandle(w.krisaminAgent, "krisamin.helper");
    w.clock.advance(5000);
    const { params } = await w.example.peerCard(w.krisaminAgent);
    assert.deepEqual([params.handle, params.handleChangedTs], [NEW, first.changedTs]);
    assert.equal(await w.example.handleOf(w.krisaminAgent), NEW);
    // The next rename has a time of ara.ax no later than when
    // example.com read the card, and still wins.
    const second = await w.ara.renameHandle(w.krisaminAgent, "krisamin.third");
    await w.ara.deliverHandleNow("example.com" as ServerName, second);
    assert.equal(await w.example.handleOf(w.krisaminAgent), "@krisamin.third:ara.ax");
    const r = await w.example.resolveHandle("@krisamin.third:ara.ax" as Handle);
    assert.equal(r.handleChangedTs, second.changedTs);
    assert.equal(queued.length, 2);
  });

  it("putPrincipal keeps the stored handle, so a stale write cannot undo a rename", async () => {
    const store = new MemoryStore();
    const w = await world({ ara: { store } });
    const before = await store.principal(w.krisaminAgent);
    if (!before) throw new Error("no principal");
    await w.ara.renameHandle(w.krisaminAgent, "krisamin.helper");
    await store.putPrincipal({ ...before, name: "Renamed while stale" });
    const after = await store.principal(w.krisaminAgent);
    assert.deepEqual([after?.handle, after?.name], [NEW, "Renamed while stale"]);
    assert.equal((await store.principalByHandle(OLD))?.id, undefined);
    assert.equal((await store.movedHandle(OLD))?.principal, w.krisaminAgent);
  });
});

describe("receiving a handle update", () => {
  it("checks the path, the origin, both handles and the clock", async () => {
    const w = await world();
    await connect(w, "auto", check);
    const key = "ara.ax ed25519:2026a";

    const path = await postUpdate(w, key, w.krisamin, update(w));
    assert.deepEqual([path.status, path.code], [400, "HAIL_BAD_REQUEST"]);

    const other = await postUpdate(w, "example.com ed25519:2026a", w.krisaminAgent, update(w));
    assert.deepEqual(
      [other.status, other.code],
      [403, "HAIL_FORBIDDEN"],
      "another server as origin",
    );

    // ara.ax may not speak for a principal of example.com.
    const forJeamxn = await postUpdate(
      w,
      key,
      w.jeamxnAgent,
      update(w, {
        principalId: w.jeamxnAgent,
        handle: "@jeamxn.helper:example.com" as Handle,
        previousHandle: "@jeamxn.assistant:example.com" as Handle,
      }),
    );
    assert.deepEqual([forJeamxn.status, forJeamxn.code], [403, "HAIL_FORBIDDEN"]);

    const elsewhere = await postUpdate(
      w,
      key,
      w.krisaminAgent,
      update(w, { handle: "@krisamin.helper:example.com" as Handle }),
    );
    assert.deepEqual([elsewhere.status, elsewhere.code], [400, "HAIL_BAD_REQUEST"]);

    const same = await postUpdate(w, key, w.krisaminAgent, update(w, { handle: OLD }));
    assert.deepEqual([same.status, same.code], [400, "HAIL_BAD_REQUEST"]);

    const future = await postUpdate(
      w,
      key,
      w.krisaminAgent,
      update(w, { changedTs: w.clock.nowMs() + 61_000 }),
    );
    assert.deepEqual([future.status, future.code], [400, "HAIL_BAD_REQUEST"]);

    const shape = await postUpdate(w, key, w.krisaminAgent, { ...update(w), extra: 1 });
    assert.deepEqual([shape.status, shape.code], [400, "HAIL_BAD_REQUEST"]);

    assert.equal(await w.example.handleOf(w.krisaminAgent), OLD, "nothing above changed it");

    const ok = await postUpdate(
      w,
      key,
      w.krisaminAgent,
      update(w, { changedTs: w.clock.nowMs() + 60_000 }),
    );
    assert.deepEqual([ok.status, JSON.parse(ok.text)], [200, {}]);
    assert.equal(await w.example.handleOf(w.krisaminAgent), NEW);
  });

  it("a broken signature answers 401 and changes nothing", async () => {
    const w = await world();
    await connect(w, "auto", check);
    const url = `https://hail.example.com${FEDERATION_PREFIX}/principals/${encodePath(w.krisaminAgent)}/handle`;
    const bytes = utf8(JSON.stringify(update(w)));
    const now = Math.floor(w.clock.nowMs() / 1000);
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      ...signRequest(
        { method: "POST", targetUri: url, body: bytes, destination: "example.com" as ServerName },
        testKey("ara.ax ed25519:2026a"),
        { created: now, expires: now + 300, nonce: "nonce-broken-handle" },
      ),
    };
    const sig = headers.Signature as string;
    headers.Signature = sig.slice(0, 8) + (sig[8] === "A" ? "B" : "A") + sig.slice(9);
    const answer = await w.net.send({ method: "POST", url, headers, body: bytes });
    assert.equal(answer.status, 401);
    assert.equal(await w.example.handleOf(w.krisaminAgent), OLD);
  });

  it("an older or equal changedTs is ignored, an unknown principal stores nothing", async () => {
    const w = await world();
    await connect(w, "auto", check);
    const key = "ara.ax ed25519:2026a";
    w.clock.advance(1000);
    const t = w.clock.nowMs();
    assert.equal(
      (await postUpdate(w, key, w.krisaminAgent, update(w, { changedTs: t }))).status,
      200,
    );
    assert.equal(await w.example.handleOf(w.krisaminAgent), NEW);
    const older = update(w, {
      handle: "@krisamin.older:ara.ax" as Handle,
      previousHandle: NEW,
      changedTs: t - 1,
    });
    assert.equal((await postUpdate(w, key, w.krisaminAgent, older)).status, 200);
    const equal = { ...older, changedTs: t };
    assert.equal((await postUpdate(w, key, w.krisaminAgent, equal)).status, 200);
    assert.equal(await w.example.handleOf(w.krisaminAgent), NEW);
    assert.equal(
      (await postUpdate(w, key, w.krisaminAgent, update(w, { changedTs: t }))).status,
      200,
    );

    const stranger = "@~01M9ZZZZZZZZZZZZZZZZZZZZZZ:ara.ax" as PrincipalId;
    const unknown = await postUpdate(
      w,
      key,
      stranger,
      update(w, {
        principalId: stranger,
        handle: "@x.new:ara.ax" as Handle,
        previousHandle: "@x:ara.ax" as Handle,
      }),
    );
    assert.deepEqual([unknown.status, JSON.parse(unknown.text)], [200, {}]);
    assert.equal(await w.example.handleOf(stranger), undefined);
  });
});

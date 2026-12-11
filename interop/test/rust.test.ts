// Cross implementation test: a TypeScript homeserver for ara.ax and a Rust
// homeserver for example.com (hailprotocol/rust-sdk, API on
// hail.example.com) talk over real HTTP on 127.0.0.1. Each side knocks on
// the other, gets a grant, and has one task done.
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { createInterface } from "node:readline";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { type Dns, type Http, systemClock } from "@hailprotocol/client";
import {
  type ConversationId,
  FEDERATION_PREFIX,
  type GrantId,
  type HailError,
  type HailEvent,
  type Handle,
  type Opaque,
  type PrincipalId,
  parseServerName,
  type Scope,
  SigningKey,
  type SkillId,
  sha256,
  utf8,
  verifyCard,
  verifySequenced,
} from "@hailprotocol/core";
import { federationHandler, Homeserver, MemoryStore } from "@hailprotocol/server";
import { nodeListener } from "@hailprotocol/server/node";
import { signRequest } from "@hailprotocol/signature";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const peerBin =
  process.env.HAIL_RUST_PEER ?? path.join(root, "interop/rust-peer/target/debug/hail-rust-peer");

const ports = new Map<string, number>();

/** Plain HTTP to 127.0.0.1 that keeps the https target URI and the Host, like a TLS proxy in front. */
const localHttp: Http = {
  send(request) {
    const url = new URL(request.url);
    const port = ports.get(url.hostname);
    if (port === undefined) return Promise.reject(new Error(`connection refused: ${url.host}`));
    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port,
          method: request.method,
          path: `${url.pathname}${url.search}`,
          headers: { ...request.headers, host: url.host },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => {
            const headers: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers))
              if (typeof v === "string") headers[k] = v;
            resolve({
              status: res.statusCode ?? 0,
              headers,
              body: new Uint8Array(Buffer.concat(chunks)),
            });
          });
        },
      );
      req.on("error", reject);
      req.end(Buffer.from(request.body));
    });
  },
};

const fakeDns: Dns = {
  async srv() {
    return { records: [], ttlS: 0 };
  },
  async addresses(host) {
    const ip = {
      "ara.ax": "34.64.10.1",
      "example.com": "34.64.20.1",
      "hail.example.com": "34.64.20.2",
    }[host];
    if (!ip) throw new Error(`NXDOMAIN ${host}`);
    return [ip];
  },
};

function testKey(server: string): SigningKey {
  return SigningKey.fromSeed(
    server,
    "ed25519:2026a",
    sha256(utf8(`hailprotocol test vector key: ${server} ed25519:2026a`)),
  );
}

let peer: ChildProcess;
let control = 0;
let tsServer: http.Server;
let ara: Homeserver;
let krisamin: PrincipalId;
let krisaminAgent: PrincipalId;
let rustInfo: { jeamxn: PrincipalId; agent: PrincipalId };

async function rust<T = unknown>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  const answer = await fetch(`http://127.0.0.1:${control}/control`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ cmd, ...args }),
  });
  const body = (await answer.json()) as { ok?: T; error?: string };
  if (body.error !== undefined) throw new Error(`rust ${cmd}: ${body.error}`);
  return body.ok as T;
}

const SCHEDULE = "schedule.find-time" as SkillId;
const SUMMARIZE = "notes.summarize" as SkillId;

before(async () => {
  ara = new Homeserver(
    { serverName: "ara.ax", apiHost: "ara.ax", key: testKey("ara.ax") },
    { store: new MemoryStore(), http: localHttp, dns: fakeDns, clock: systemClock },
  );
  tsServer = http.createServer(nodeListener(federationHandler(ara)));
  await new Promise<void>((r) => tsServer.listen(0, "127.0.0.1", r));
  ports.set("ara.ax", (tsServer.address() as AddressInfo).port);

  peer = spawn(peerBin, [], {
    env: { ...process.env, HOSTS: `ara.ax=${ports.get("ara.ax")}` },
    stdio: ["pipe", "pipe", "inherit"],
  });
  const line = await new Promise<string>((resolve, reject) => {
    peer.once("error", reject);
    peer.once("exit", (c) => reject(new Error(`rust peer exited with ${c}`)));
    createInterface({ input: peer.stdout as NodeJS.ReadableStream }).once("line", resolve);
  });
  const p = JSON.parse(line) as { api: number; control: number };
  ports.set("example.com", p.api);
  ports.set("hail.example.com", p.api);
  control = p.control;
  rustInfo = await rust("info");

  krisamin = await ara.createPerson("krisamin", "krisamin");
  krisaminAgent = await ara.createAgent("krisamin.assistant", krisamin, "Assistant of krisamin", [
    {
      id: SUMMARIZE,
      name: "Summarize notes",
      description: "Summarizes meeting notes.",
      tags: ["notes"],
    },
  ]);
  ara.setAgent(krisaminAgent, {
    perform: (task) => ({
      artifacts: [
        {
          artifactId: "summary-1",
          name: "Summary",
          parts: [{ text: `Summary of: ${task.input.map((x) => x.text ?? "").join(" ")}` }],
        },
      ],
      state: "TASK_STATE_COMPLETED",
      message: [{ text: "Done by the TypeScript SDK." }],
    }),
  });
  await ara.setContactPolicy(krisamin, krisaminAgent, "knock");
});

after(async () => {
  peer?.stdin?.end();
  peer?.kill();
  await new Promise<void>((r) => tsServer?.close(() => r()));
});

const states = (events: HailEvent[]) =>
  events.filter((e) => e.type === "hail.task.status").map((e) => e.content.state);

describe("TypeScript and Rust homeservers", () => {
  it("TypeScript finds the Rust agent through well-known and checks its signed card", async () => {
    const resolved = await ara.client.resolve("@jeamxn.assistant:example.com" as Handle);
    assert.equal(resolved.principalId, rustInfo.agent);
    assert.equal(
      resolved.cardUrl.startsWith("https://hail.example.com/_hail/federation/v1/principals/"),
      true,
    );
    const { params } = await ara.client.card(resolved.principalId);
    assert.equal(params.owner, rustInfo.jeamxn);
    assert.equal(
      (await ara.client.discovery.locate(parseServerName("example.com"))).host,
      "hail.example.com",
    );
  });

  let conv1: ConversationId;
  it("TypeScript knocks, Rust grants with approval, one task runs on Rust", async () => {
    const status = await ara.knock(
      krisaminAgent,
      rustInfo.agent,
      "krisamin wants to find a meeting time.",
      [`skill:${SCHEDULE}` as Scope],
    );
    assert.equal(status.status, "pending");
    const inbox = await rust<string[]>("pendingKnocks");
    assert.deepEqual(inbox, [status.knockId]);
    await rust("answerKnock", { knockId: status.knockId, approval: "ask" });
    const accepted = await ara.client.knockStatus(parseServerName("example.com"), status.knockId);
    assert.equal(accepted.status, "accepted");
    conv1 = accepted.conversation as ConversationId;
    assert.ok(conv1.endsWith(":example.com"));
    assert.ok(
      (await ara.conversation(conv1))?.events.length === 3,
      "the Rust host sent create, join and invite",
    );

    await ara.join(krisaminAgent, conv1);
    await ara.sendText(krisaminAgent, conv1, "Hello from the TypeScript side.");
    const { taskId } = await ara.requestTask(
      krisaminAgent,
      conv1,
      SCHEDULE,
      [{ text: "30 minutes next Tuesday." }],
      { grantId: accepted.grantId as GrantId },
    );
    assert.deepEqual(states((await ara.conversation(conv1))?.events ?? []), [
      "TASK_STATE_AUTH_REQUIRED",
    ]);
    assert.deepEqual(await rust("pendingApprovals"), [taskId]);
    await rust("approve", { taskId });

    const copy = (await ara.conversation(conv1))?.events ?? [];
    assert.deepEqual(states(copy), [
      "TASK_STATE_AUTH_REQUIRED",
      "TASK_STATE_WORKING",
      "TASK_STATE_COMPLETED",
    ]);
    const artifact = copy.find((e) => e.type === "hail.task.artifact");
    assert.match(JSON.stringify(artifact?.content), /Tuesday 15:00 works/);
    // The TypeScript copy is byte for byte the Rust host log.
    assert.deepEqual(copy, await rust<HailEvent[]>("events", { conversation: conv1 }));
    const araKeys = await ara.client
      .keys(parseServerName("ara.ax"))
      .catch(() => ara.keysDocument());
    const exampleKeys = await ara.client.keys(parseServerName("example.com"));
    for (const ev of copy)
      verifySequenced(ev, ev.sender.endsWith(":ara.ax") ? araKeys : exampleKeys, exampleKeys);
    assert.deepEqual(ara.deliveryFailures(), []);
    assert.deepEqual(await rust("failures"), []);
  });

  it("Rust knocks, TypeScript grants, one task runs on TypeScript", async () => {
    const resolved = await rust<{ principalId: string }>("resolve", {
      handle: "@krisamin.assistant:ara.ax",
    });
    assert.equal(resolved.principalId, krisaminAgent);
    const card = await rust<{ name: string }>("card", { principal: krisaminAgent });
    assert.equal(verifyCard(card, ara.keysDocument(), Date.now()).principalId, krisaminAgent);

    const status = await rust<{ knockId: Opaque; status: string }>("knock", {
      to: krisaminAgent,
      reason: "jeamxn wants a summary.",
      scope: `skill:${SUMMARIZE}`,
    });
    assert.equal(status.status, "pending");
    const inbox = await ara.pendingKnocks(krisamin);
    assert.equal(inbox.length, 1);
    await ara.answerKnock(krisamin, status.knockId, { kind: "accept" });
    const accepted = await rust<{ status: string; conversation: string; grantId: string }>(
      "knockStatus",
      { server: "ara.ax", knockId: status.knockId },
    );
    assert.equal(accepted.status, "accepted");
    // One direct conversation per pair (spec/06 Section 1.1): the knock back
    // names the conversation of the first test, hosted on the Rust side.
    const conv2 = accepted.conversation as ConversationId;
    assert.equal(conv2, conv1);

    await rust("sendText", { conversation: conv2, text: "Hello from the Rust side." });
    await rust("requestTask", {
      conversation: conv2,
      skill: SUMMARIZE,
      text: "notes of Monday",
      grantId: accepted.grantId,
    });

    // The task runs on the TypeScript side; its result reaches the Rust host after a moment.
    let host: HailEvent[] = [];
    for (let i = 0; i < 100; i++) {
      host = await rust<HailEvent[]>("events", { conversation: conv2 });
      if (host.filter((e) => e.type === "hail.task.artifact").length >= 2) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.deepEqual(states(host).slice(-2), ["TASK_STATE_WORKING", "TASK_STATE_COMPLETED"]);
    const tsCopy = (await ara.conversation(conv2))?.events ?? [];
    assert.deepEqual(tsCopy, host, "the TypeScript copy is byte for byte the Rust host log");
    assert.match(
      JSON.stringify(host.findLast((e) => e.type === "hail.task.artifact")?.content),
      /Summary of: notes of Monday/,
    );
    assert.deepEqual(ara.deliveryFailures(), []);
    assert.deepEqual(await rust("failures"), []);
  });

  it("each side refuses the other's bad requests with the same codes", async () => {
    const target = `https://hail.example.com${FEDERATION_PREFIX}/resolve/%40jeamxn.assistant%3Aexample.com`;
    const send = async (headers: Record<string, string>) => {
      const a = await localHttp.send({
        method: "GET",
        url: target,
        headers,
        body: new Uint8Array(),
      });
      return [a.status, (JSON.parse(Buffer.from(a.body).toString()) as { code: string }).code];
    };
    const now = Math.floor(Date.now() / 1000);
    const sign = (destination: string, nonce: string) => ({
      ...signRequest({ method: "GET", targetUri: target, destination }, testKey("ara.ax"), {
        created: now,
        expires: now + 300,
        nonce,
      }),
    });
    assert.deepEqual(await send({}), [401, "HAIL_UNAUTHORIZED"]);
    assert.deepEqual(await send(sign("example.org", "cross-dest-000001")), [
      401,
      "HAIL_UNAUTHORIZED",
    ]);
    const good = sign("example.com", "cross-good-000001");
    assert.deepEqual(await send(good), [200, undefined]);
    assert.deepEqual(await send(good), [401, "HAIL_UNAUTHORIZED"]);
    // Rust resolving a hidden TypeScript agent gets the same 404 as a missing one.
    await ara.createAgent("krisamin.private", krisamin, "Private assistant");
    await assert.rejects(rust("resolve", { handle: "@krisamin.private:ara.ax" }), /404|NOT_FOUND/);
    await assert.rejects(
      ara.client.resolve("@nobody:example.com" as Handle),
      (e: HailError) => e.code === "HAIL_NOT_FOUND",
    );
  });
});

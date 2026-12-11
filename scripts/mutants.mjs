#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Mutation check: each mutant breaks one rule the tests are meant to guard.
// The script applies it, runs the tests, expects at least one failure, and
// restores the file. A mutant that leaves the tests green is a gap.
//   node scripts/mutants.mjs          all mutants
//   node scripts/mutants.mjs replay   only names containing "replay"
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const P = (p) => path.join(root, "packages", p);

const mutants = [
  [
    "performer-not-member-accepted",
    "server/src/homeserver.ts",
    'if (!isJoined(conv, named)) throw badEvent("performer is not a joined member");',
    "",
    "server",
  ],
  [
    "performer-dropped-by-redaction",
    "core/src/event.ts",
    '"hail.task.request": ["taskId", "skill", "performer"],',
    '"hail.task.request": ["taskId", "skill"],',
    "core",
  ],
  [
    "jcs-key-order",
    "core/src/jcs.ts",
    "Object.keys(record).sort()",
    "Object.keys(record).sort((a, b) => a.localeCompare(b))",
    "core",
  ],
  [
    "origin-input-keeps-depth",
    "core/src/event.ts",
    'role === "origin" ? ["signatures", "eventId", "depth"]',
    'role === "origin" ? ["signatures", "eventId"]',
    "core",
  ],
  [
    "content-hash-ignored",
    "core/src/event.ts",
    "return event.hashes?.sha256 === contentHash(event);",
    "return event.hashes !== undefined;",
    "core",
  ],
  [
    "expired-key-accepted",
    "core/src/keys.ts",
    "if (old.expiredTs === undefined || old.expiredTs <= signedAtMs) {",
    "if (false) {",
    "core signature server",
  ],
  [
    "card-server-unchecked",
    "core/src/card.ts",
    "if (serverNameOf(params.principalId) !== keys.serverName)",
    "if (false)",
    "core",
  ],
  [
    "schema-pattern-ignored",
    "core/src/schema.ts",
    'if (typeof s.pattern === "string" && !this.#pattern(s.pattern).test(v))',
    "if (false)",
    "core",
  ],
  [
    "chain-five-hops",
    "core/src/chain.ts",
    "export const MAX_HOPS = 4;",
    "export const MAX_HOPS = 5;",
    "server",
  ],
  [
    "chain-loop-allowed",
    "core/src/chain.ts",
    "if (new Set(chain.via).size !== chain.via.length)",
    "if (false)",
    "server",
  ],
  [
    "destination-unchecked",
    "signature/src/index.ts",
    'if (req.headers.get("hail-destination") !== thisServer)',
    "if (false)",
    "signature server",
  ],
  [
    "replay-allowed",
    "signature/src/index.ts",
    "return at !== undefined && nowS - at < NONCE_WINDOW_S;",
    "return false;",
    "signature server",
  ],
  [
    "nonce-burned-before-verify",
    "signature/src/index.ts",
    "  // 6.\n",
    "  await nonces.record(origin, params.nonce, nowS);\n  // 6.\n",
    "signature server",
  ],
  [
    "signature-not-checked",
    "signature/src/index.ts",
    "if (!verifyEd25519(key, p.base, p.signature))",
    "if (false)",
    "signature server",
  ],
  ["private-address-allowed", "client/src/net.ts", "    a === 10 ||\n", "", "client server"],
  [
    "owner-policy-visible",
    "server/src/homeserver.ts",
    '      case "owner":\n        return contacted;',
    '      case "owner":\n        return true;',
    "server",
  ],
  [
    "owner-policy-knock",
    "server/src/homeserver.ts",
    'if (target.contactPolicy === "owner") throw notFound();',
    "",
    "server",
  ],
  [
    "revoked-grant-used",
    "server/src/homeserver.ts",
    "g.grant.revokedTs === undefined &&",
    "",
    "server",
  ],
  [
    "block-not-silent",
    "server/src/homeserver.ts",
    "if (this.#isLocal(m) && m !== sender && (await this.#isBlocked(m, sender, onBehalf))) {",
    "if (false) {",
    "server",
  ],
  [
    "block-knock-visible",
    "server/src/homeserver.ts",
    '        silentlyDeclined: true,\n        state: "declined",',
    '        silentlyDeclined: false,\n        state: "pending",',
    "server",
  ],
  [
    "turns-thirty-one",
    "server/src/homeserver.ts",
    "export const MAX_TURNS = 30;",
    "export const MAX_TURNS = 31;",
    "server",
  ],
  [
    "knock-rate-four",
    "server/src/homeserver.ts",
    "export const KNOCKS_PER_PAIR_PER_DAY = 3;",
    "export const KNOCKS_PER_PAIR_PER_DAY = 4;",
    "server",
  ],
  [
    "origin-signature-unchecked",
    "server/src/homeserver.ts",
    'verifyEventSignature(ev, "origin", await this.#keysOf(origin));',
    "await this.#keysOf(origin);",
    "server",
  ],
  [
    "approval-skipped",
    "server/src/homeserver.ts",
    'if (approval === "ask") {',
    "if (false) {",
    "server",
  ],
  [
    "s1-person-default-contacts",
    "server/src/homeserver.ts",
    'contactPolicy: kind === "agent" ? "owner" : "knock",',
    'contactPolicy: kind === "agent" ? "owner" : "contacts",',
    "server",
  ],
  [
    "s1-organization-hidden",
    "server/src/homeserver.ts",
    "...(this.config.organization.length > 0",
    "...(this.config.organization.length < 0",
    "server",
  ],
  [
    "s1-decline-not-rejected",
    "server/src/homeserver.ts",
    'await this.#endWaiting(convId, task, "TASK_STATE_REJECTED",',
    'await this.#endWaiting(convId, task, "TASK_STATE_FAILED",',
    "server",
  ],
  [
    "s1-approval-expires-late",
    "server/src/homeserver.ts",
    "if (a.untilTs > now) continue;",
    "if (a.untilTs >= now) continue;",
    "server",
  ],
  [
    "s1-approval-deadline-ignored",
    "server/src/homeserver.ts",
    "untilTs: deadline ?? this.#now() + APPROVAL_WAIT_MS,",
    "untilTs: this.#now() + APPROVAL_WAIT_MS + (deadline ?? 0) * 0,",
    "server",
  ],
  [
    "s1-a2a-hail-origin-unverified",
    "server/src/handler.ts",
    'if (request.headers.has("hail-origin") || request.headers.has("signature")) await signed();',
    "",
    "server",
  ],
  [
    "s1-deliver-ignored",
    "server/src/homeserver.ts",
    "if (!this.#deliver) return [{ fanOut: conv.id, events }];",
    "return [{ fanOut: conv.id, events }];",
    "server",
  ],
  [
    "s1-lock-ignored",
    "server/src/homeserver.ts",
    "return this.#lockDep ? this.#lockDep(conversation, fn) : this.#seq.run(fn);",
    "return this.#seq.run(fn);",
    "server",
  ],
  [
    "s1-append-no-conflict",
    "server/src/store.ts",
    "if (nextDepth(c) !== fromDepth)",
    "if (nextDepth(c) < 0)",
    "server",
  ],
  [
    "s1-accepted-ignored",
    "server/src/homeserver.ts",
    "if (isAccepted(output)) return;",
    'if (isAccepted(output)) output = { artifacts: [], state: "TASK_STATE_COMPLETED" };',
    "server",
  ],
  [
    "s1-tasks-not-saved",
    "server/src/homeserver.ts",
    "if (task) await this.store.putTask(conv.id, task);",
    "",
    "server",
  ],
  [
    "handle-moved-answers-not-found",
    "server/src/homeserver.ts",
    "if (!moved || moved.untilTs <= this.#now()) throw notFound();",
    "throw notFound();",
    "server",
  ],
  [
    "handle-moved-never-expires",
    "server/src/homeserver.ts",
    "if (!moved || moved.untilTs <= this.#now()) throw notFound();",
    "if (!moved) throw notFound();",
    "server",
  ],
  [
    "handle-moved-leaks-hidden",
    "server/src/homeserver.ts",
    "if (!now || !this.#visibleTo(now, origin)) throw notFound();",
    "if (!now) throw notFound();",
    "server",
  ],
  [
    "handle-reservation-ignored",
    "server/src/homeserver.ts",
    "return !moved || moved.principal === self || moved.untilTs <= this.#now();",
    "return true;",
    "server",
  ],
  [
    "handle-update-not-sent",
    "server/src/homeserver.ts",
    "for (const server of await this.peersOf(p.id)) {",
    "for (const server of [] as ServerName[]) {",
    "server",
  ],
  [
    "handle-update-path-unchecked",
    "server/src/homeserver.ts",
    "if (update.principalId !== principal)",
    "if (false)",
    "server",
  ],
  [
    "handle-update-origin-unchecked",
    "server/src/homeserver.ts",
    'if (server !== origin) throw forbidden("the principal is not on the origin server");',
    "",
    "server",
  ],
  [
    "handle-update-handle-server-unchecked",
    "server/src/homeserver.ts",
    "serverNameOf(update.handle) !== server ||",
    "",
    "server",
  ],
  [
    "handle-update-same-handles",
    "server/src/homeserver.ts",
    "update.handle === update.previousHandle",
    "false",
    "server",
  ],
  [
    "handle-update-future-accepted",
    "server/src/homeserver.ts",
    "if (update.changedTs > this.#now() + HANDLE_CLOCK_SKEW_MS)",
    "if (false)",
    "server",
  ],
  [
    "handle-update-older-wins",
    "server/src/homeserver.ts",
    "if (kept && (kept.changedTs >= changedTs || kept.handle === handle)) return false;",
    "if (kept && kept.handle === handle) return false;",
    "server",
  ],
  [
    "handle-update-equal-wins",
    "server/src/homeserver.ts",
    "if (kept && (kept.changedTs >= changedTs || kept.handle === handle)) return false;",
    "if (kept && (kept.changedTs > changedTs || kept.handle === handle)) return false;",
    "server",
  ],
  [
    "handle-update-unknown-stored",
    "server/src/homeserver.ts",
    "if (await this.#holds(update.principalId))",
    "if (true)",
    "server",
  ],
  [
    "handle-card-no-catch-up",
    "server/src/homeserver.ts",
    "await this.#learnHandle(principal, answer.params.handle, answer.params.handleChangedTs);",
    "",
    "server",
  ],
  [
    "put-principal-overwrites-handle",
    "server/src/store.ts",
    "next.handle = stored.handle;",
    "",
    "server",
  ],
  [
    "resolve-cache-not-forgotten",
    "server/src/homeserver.ts",
    "this.client.forgetPrincipal(principal);",
    "",
    "server",
  ],
  [
    "resolve-moved-other-server",
    "client/src/client.ts",
    "serverNameOf(e.handle as Handle) === server &&",
    "",
    "server",
  ],
  [
    "handle-card-uses-own-clock",
    "server/src/homeserver.ts",
    "await this.#learnHandle(principal, answer.params.handle, answer.params.handleChangedTs);",
    "await this.#learnHandle(principal, answer.params.handle, this.#now() + 10_000);",
    "server",
  ],
  [
    "handle-changed-ts-not-served",
    "server/src/homeserver.ts",
    "      handleChangedTs: p.handleChangedTs,\n      principalId: p.id,",
    "      handleChangedTs: 0,\n      principalId: p.id,",
    "server",
  ],
  [
    "pair-knock-makes-new",
    "server/src/homeserver.ts",
    "(await this.#reuseDirect(agent.id, k.knock.from)) ??",
    "",
    "server",
  ],
  [
    "pair-merged-takes-events",
    "server/src/homeserver.ts",
    "if (merged !== undefined) throw forbidden(",
    "",
    "server",
  ],
  [
    "pair-tombstone-anyone",
    "server/src/homeserver.ts",
    "if (sender !== pairOf(conv)?.[0])",
    "if (sender === undefined)",
    "server",
  ],
  [
    "pair-survivor-later",
    "server/src/homeserver.ts",
    "    live.sort(survivorOrder);\n",
    "    live.sort(survivorOrder).reverse();\n",
    "server",
  ],
  [
    "pair-merge-ignores-task",
    "server/src/homeserver.ts",
    "if (Object.values(conv.tasks).some((t) => !isTerminal(t.state))) {\n        await this.store.putMerge(record);",
    "if (Object.values(conv.tasks).length < 0) {\n        await this.store.putMerge(record);",
    "server",
  ],
  [
    "pair-knock-status-old",
    "server/src/homeserver.ts",
    "status.conversation = await this.#followMerges(k.conversation);",
    "status.conversation = k.conversation;",
    "server",
  ],
  [
    "pair-participant-not-told",
    "server/src/homeserver.ts",
    "if (this.#onMerged) await this.#onMerged(convId, successor);",
    "",
    "server",
  ],
  [
    "pair-participant-skips-grant",
    "server/src/homeserver.ts",
    "    if (!grant && !isPublic)\n      return reject(",
    "    if (false)\n      return reject(",
    "server",
  ],
  [
    "pair-participant-never-runs",
    "server/src/homeserver.ts",
    "        after.push({ performHere: convId, task: task.id });",
    "        void task;",
    "server",
  ],
];

const only = process.argv[2];
let red = 0;
let green = 0;
for (const [name, file, from, to, pkgs] of mutants) {
  if (only && !name.includes(only)) continue;
  const full = P(file);
  const original = fs.readFileSync(full, "utf8");
  if (original.split(from).length !== 2) {
    console.error(`${name}: the text to change is not found exactly once in ${file}`);
    process.exit(2);
  }
  fs.writeFileSync(full, original.replace(from, to));
  try {
    const files = pkgs.split(" ").flatMap((p) =>
      fs
        .readdirSync(P(`${p}/test`))
        .filter((f) => f.endsWith(".test.ts"))
        .map((f) => P(`${p}/test/${f}`)),
    );
    const run = spawnSync(
      process.execPath,
      ["--conditions=source", "--test", "--test-reporter=dot", ...files],
      { cwd: root, encoding: "utf8" },
    );
    const failed = run.status !== 0;
    if (failed) red++;
    else green++;
    console.log(`${failed ? "RED  " : "GREEN"} ${name}`);
  } finally {
    fs.writeFileSync(full, original);
  }
}
console.log(`${red} red, ${green} green`);
process.exit(green === 0 ? 0 : 1);

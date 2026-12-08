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

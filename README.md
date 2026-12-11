<p><picture><source media="(prefers-color-scheme: dark)" srcset="https://hailprotocol.org/assets/logo-dark.svg"><img src="https://hailprotocol.org/assets/logo.svg" alt="Hail" width="80"></picture></p>

# Hail TypeScript SDK

TypeScript implementation of [Hail Core 1.0](https://github.com/hailprotocol/specification): federated addresses, discovery, identity and access control for A2A agents.

The specification is the source of truth. This repository pins it as a git submodule in `spec/`. The tests read the vectors and examples from there, reproduce every test vector byte for byte, and give the same verdict as Ajv for every schema example and every schema block in the documents.

> Status: draft. Hail Core 1.0 is not final, and the API of these packages will change with it. The packages are on npm under [`@hailprotocol`](https://www.npmjs.com/org/hailprotocol).

## Conformance

[![Hail Core](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/hailprotocol/conformance/main/results/typescript-sdk.badge.json)](https://github.com/hailprotocol/conformance/blob/main/results/typescript-sdk.md)

The [conformance suite](https://github.com/hailprotocol/conformance) runs a homeserver built on these packages against every Hail Core case over HTTP. Its CI keeps the [latest result](https://github.com/hailprotocol/conformance/blob/main/results/typescript-sdk.md) for the SDK commit it pins.

## Packages

| Package                   | What it does                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `@hailprotocol/core`      | Identifiers and their grammar, JCS (RFC 8785), events with content hash, redaction, origin and host signatures and event IDs, Ed25519 server keys and key documents, Agent Card signatures (A2A v1.0 JWS), error codes, wire types and a JSON Schema checker loaded with the specification schemas                                                                       |
| `@hailprotocol/signature` | RFC 9421 HTTP Message Signatures with the Hail profile: label `hail`, five covered components, RFC 9530 `Content-Digest`, the eight checks of spec/05 in order, nonce store                                                                                                                                                                                              |
| `@hailprotocol/client`    | Discovery (well-known, SRV, port 443) with the cache rules, refusal of private and other non public addresses, verified key documents and cards, signed `resolve`, `knock`, `send` and history. `@hailprotocol/client/node` adds DNS over `node:dns`                                                                                                                     |
| `@hailprotocol/server`    | A homeserver not tied to a framework: access control in the order of spec/08, conversation hosting with the second signature, knocks, grants, approvals and budgets, a `Store` interface with a memory implementation, a fetch style handler (`Request` to `Response`) and an in memory network for tests. `@hailprotocol/server/node` adapts the handler to `node:http` |

Runtime: Node 22.18 or later. `core`, `signature` and `client` use only Web APIs and run in browsers too. Cryptography comes from the audited `@noble/curves` and `@noble/hashes`; there are no other runtime dependencies.

## Use

```ts
import http from "node:http";
import { fetchHttp } from "@hailprotocol/client";
import { nodeDns } from "@hailprotocol/client/node";
import { SigningKey } from "@hailprotocol/core";
import { federationHandler, Homeserver, MemoryStore } from "@hailprotocol/server";
import { nodeListener } from "@hailprotocol/server/node";

const key = SigningKey.generate("example.com", "ed25519:2026a");
const hs = new Homeserver(
  { serverName: "example.com", apiHost: "hail.example.com", key },
  { store: new MemoryStore(), http: fetchHttp(), dns: nodeDns() },
);
const person = await hs.createPerson("jeamxn", "jeamxn");
const agent = await hs.createAgent("jeamxn.assistant", person, "Assistant of jeamxn");
await hs.setContactPolicy(person, agent, "knock");

// Behind a TLS proxy that keeps the Host header and the original path.
http.createServer(nodeListener(federationHandler(hs))).listen(8080);
```

`federationHandler` is a plain `(request: Request) => Promise<Response>`, so it also mounts in Hono, Deno, Bun or a worker. The RFC 9421 `@target-uri` is rebuilt as `https://<Host><original path and query>`; pass `hostOf` when a proxy rewrites the host.

## Embed in a server with a database

A server that runs several processes for one server name plugs its own storage, lock and delivery queue into the same `Homeserver`:

| Seam                                 | What the server provides                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Store`                              | Principals, knocks, grants, transaction results, approvals, and conversations as an append only log: `appendEvents(id, events, fromDepth)` refuses with `StoreConflict` when the log does not end at `fromDepth`, `events(id, from, limit)` reads a range, `putTask` keeps task records. Handles: `putPrincipal` keeps the stored `handle` of an existing principal, so only `renameHandle` (which also reserves the old handle for `movedHandle`) changes it; `peerHandle` and `putPeerHandle` keep the handle shown for a principal of another server, keyed by its principal ID with the `changedTs` it came with. |
| `deps.nonces`                        | A `NonceStore` shared by every process (spec/05 Section 3.1).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `deps.lock(conversation, fn)`        | Runs `fn` while no other writer touches the conversation, for example a row lock in the transaction that `fn` writes in.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `deps.deliver(delivery)`             | Called inside the lock for each participant server; put the delivery in an outbox in the same transaction. A worker sends it with `hs.deliverNow(delivery)` and retries with the same `txnId`. Without it, the homeserver sends right away and only records failures.                                                                                                                                                                                                                                                                                                                                                 |
| `deps.deliverHandle(server, update)` | Called after `Store.renameHandle` for each server that holds the renamed principal; put the handle update in the same outbox transaction. A worker sends it with `hs.deliverHandleNow(server, update)` and retries. Without it, the homeserver sends right away and only records failures.                                                                                                                                                                                                                                                                                                                            |
| `Agent.perform`                      | May return `{ accepted: true }` and answer later with `hs.reportTask(conversation, taskId, output)`; `TaskInput.conversation` names the conversation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Timer                                | Call `hs.expireApprovals()` now and then: tasks waiting for owner approval end with `TASK_STATE_FAILED` at the request deadline or after 7 days. `hs.declineTask` ends one with `TASK_STATE_REJECTED`.                                                                                                                                                                                                                                                                                                                                                                                                                |

## Develop

```sh
git clone --recurse-submodules https://github.com/hailprotocol/typescript-sdk
pnpm install
pnpm typecheck && pnpm lint && pnpm test
pnpm mutants        # every mutant must turn a test red
pnpm test:interop   # needs Rust: runs a rust-sdk homeserver against this one
```

Tests run the TypeScript sources directly (`node --conditions=source`). `pnpm build` writes `dist/` for each package.

| Test                                      | What it checks                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `packages/core/test/vectors.test.ts`      | Keys, JCS, identifiers, events (hash, both signatures, event ID, redaction), card signature and key document vectors, byte for byte                                                                                                                                                                                                                                                                                                                     |
| `packages/core/test/schemas.test.ts`      | Every example under `examples/valid` and `examples/invalid`, the objects inside the vectors and every `<!-- schema: ... -->` block in the documents, with the same verdict as Ajv                                                                                                                                                                                                                                                                       |
| `packages/signature/test/vectors.test.ts` | Request signature vectors, and each failed check of spec/05 Section 3.1                                                                                                                                                                                                                                                                                                                                                                                 |
| `packages/client/test/client.test.ts`     | Non public address ranges, path encoding, discovery order and caching                                                                                                                                                                                                                                                                                                                                                                                   |
| `packages/server/test/federation.test.ts` | Two homeservers in memory (`ara.ax`, and `example.com` delegating to `hail.example.com`): knock, grant, approval and a task; broken signature, nonce replay, expired key, wrong `Hail-Destination`, five hops, a loop in `via`, revoked grant, silent drop after a block, 404 under the `owner` policy, more than 30 turns, knock rate, SRV fallback, private addresses                                                                                 |
| `packages/server/test/embedding.test.ts`  | Draft 3 rules (persons start with `knock`, `organization` in `GET server`, approval decline and expiry, bare A2A callers) and the embedding seams: delivery queued inside the lock and sent later with the same `txnId`, an agent that answers later, append conflicts and ranges in the memory store                                                                                                                                                   |
| `packages/server/test/handle.test.ts`     | Draft 4 handle renames: 410 `HAIL_HANDLE_MOVED` with the new handle for 90 days and the same 404 as a missing handle when hidden, the reservation, handle updates queued through `deliverHandle` only to servers that hold the principal, catching up from the card, the receiving checks (path, origin, both handles, clock, signature), the largest `changedTs` wins, `putPrincipal` cannot undo a rename, and the client never caches a moved answer |
| `interop/test/rust.test.ts`               | This SDK and [rust-sdk](https://github.com/hailprotocol/rust-sdk) over real HTTP: each side knocks on the other, gets a grant and has one task done, and both logs are equal                                                                                                                                                                                                                                                                            |

To move the pinned specification, check out another commit in `spec/` and run `node scripts/gen-schemas.mjs`.

## Release

The four packages share one version and are published together by [`release.yml`](.github/workflows/release.yml) with [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/): GitHub Actions signs in to npm with OIDC, so there is no npm token, and npm attaches a provenance statement to each package.

```sh
node scripts/release.mjs version 0.2.1   # set the version in every package.json
git commit -S -am "chore: release 0.2.1"  # through a pull request, like any change to main
git tag -s v0.2.1 <main commit> && git push origin v0.2.1
```

The workflow checks that the tag is on `main` and matches every package version, runs the same checks as CI, then publishes `core`, `signature`, `client` and `server` in that order. A version that is already on npm is skipped, so a failed run can be re-run. `node scripts/release.mjs publish --dry-run` shows what would be published.

Each package on npmjs.com names this repository, `release.yml` and the environment `npm` as its trusted publisher, with direct `npm publish` allowed. The `npm` environment only accepts `v*.*.*` tags.

## License

Code is under the Apache License 2.0 (`LICENSE`). The specification in `spec/` is under its own license.

Created by the ara team.

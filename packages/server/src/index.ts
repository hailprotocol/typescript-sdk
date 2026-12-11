/**
 * A Hail homeserver that is not tied to a framework: access control in the
 * order of spec/08 Section 1, conversation hosting, knocks, grants and
 * budgets, a `Store` seam with an in memory implementation, a fetch style
 * handler for the federation API and an in memory network for tests. The
 * Node `http` adapter is in `@hailprotocol/server/node`.
 *
 * An embedding server plugs in its own conversation lock and delivery queue
 * through `HomeserverDeps.lock` and `HomeserverDeps.deliver`, and agents may
 * answer later through `Homeserver.reportTask`.
 *
 * Handle renames: `renameHandle`, `deps.deliverHandle` and the handle
 * update endpoint (spec/09 Section 6).
 *
 * One direct conversation per pair: an accepted knock reuses the live one,
 * `mergeDirects` and `retryMerges` merge two with a tombstone, and
 * `deps.onMerged` tells the embedding server (spec/06 Section 1.1).
 *
 * Not covered yet: a retry queue of its own, media storage,
 * redaction handling, group conversations with more than two servers and
 * the full A2A surface.
 *
 * @packageDocumentation
 */
export * from "./agent.ts";
export * from "./handler.ts";
export * from "./homeserver.ts";
export * from "./memory-net.ts";
export * from "./store.ts";

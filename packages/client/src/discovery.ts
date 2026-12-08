/**
 * From a server name to the host and port of its federation API (spec/04 Section 1).
 */
import {
  fromUtf8,
  HailError,
  hostOf,
  isIdentifier,
  isObject,
  portOf,
  type ServerName,
  WELL_KNOWN_PATH,
} from "@hailprotocol/core";
import type { Clock, Dns, Http } from "./net.ts";
import { isNonPublic } from "./net.ts";

/** Shortest time a success is cached. */
export const MIN_CACHE_MS = 60 * 60 * 1000;
/** Longest time a success is cached. */
export const MAX_CACHE_MS = 48 * 60 * 60 * 1000;
/** How long a failure is cached. */
export const FAILURE_CACHE_MS = 10 * 60 * 1000;

/** Which discovery step produced a target. */
export type Found = "explicitPort" | "wellKnown" | "srv" | "default";

/** Where the federation API of a server lives. */
export interface Target {
  host: string;
  port: number;
  via: Found;
}

/** `https://host[:port]`, without the port when it is 443. */
export function baseUrl(t: Target): string {
  return t.port === 443 ? `https://${t.host}` : `https://${t.host}:${t.port}`;
}

/** Discovery failed or a target was refused. */
export class DiscoveryError extends Error {
  /** True when the host resolved to a non public address. */
  readonly nonPublic: boolean;
  constructor(message: string, nonPublic = false) {
    super(message);
    this.name = "DiscoveryError";
    this.nonPublic = nonPublic;
  }
}

function maxAgeMs(cacheControl: string | undefined): number | undefined {
  if (!cacheControl) return undefined;
  for (const item of cacheControl.split(",")) {
    const [name, value] = item.trim().split("=");
    if (name?.toLowerCase() === "max-age" && value && /^[0-9]+$/.test(value.trim()))
      return Number(value.trim()) * 1000;
  }
  return undefined;
}

const clamp = (ms: number) => Math.min(MAX_CACHE_MS, Math.max(MIN_CACHE_MS, ms));

type Cached =
  | { ok: true; target: Target; until: number }
  | { ok: false; reason: string; nonPublic: boolean; until: number };

/** Options of `Discovery`. */
export interface DiscoveryOptions {
  http: Http;
  dns: Dns;
  clock: Clock;
  /** Operator exception for testing: hosts allowed to resolve to non public addresses (spec/04 rule 3). */
  allowNonPublic?: Iterable<string>;
}

/** Discovery with the cache rules of spec/04. */
export class Discovery {
  readonly #http: Http;
  readonly #dns: Dns;
  readonly #clock: Clock;
  readonly #allow: Set<string>;
  readonly #cache = new Map<string, Cached>();

  constructor(options: DiscoveryOptions) {
    this.#http = options.http;
    this.#dns = options.dns;
    this.#clock = options.clock;
    this.#allow = new Set(options.allowNonPublic ?? []);
  }

  /** Forgets every cached answer. */
  clearCache(): void {
    this.#cache.clear();
  }

  /** Throws `DiscoveryError` when `host` has no address or a non public one. */
  async checkPublic(host: string): Promise<void> {
    if (this.#allow.has(host)) return;
    let addresses: string[];
    try {
      addresses = await this.#dns.addresses(host);
    } catch (e) {
      throw new DiscoveryError(`${host}: ${(e as Error).message}`);
    }
    if (addresses.length === 0) throw new DiscoveryError(`${host} has no address`);
    const bad = addresses.find(isNonPublic);
    if (bad !== undefined) throw new DiscoveryError(`${host} resolves to ${bad}`, true);
  }

  /** The federation API host of `server`. */
  async locate(server: ServerName): Promise<Target> {
    const now = this.#clock.nowMs();
    const hit = this.#cache.get(server);
    if (hit && now < hit.until) {
      if (hit.ok) return hit.target;
      throw new DiscoveryError(hit.reason, hit.nonPublic);
    }
    try {
      const [target, ttl] = await this.#lookup(server);
      this.#cache.set(server, { ok: true, target, until: now + ttl });
      return target;
    } catch (e) {
      const err = e instanceof DiscoveryError ? e : new DiscoveryError((e as Error).message);
      this.#cache.set(server, {
        ok: false,
        reason: err.message,
        nonPublic: err.nonPublic,
        until: now + FAILURE_CACHE_MS,
      });
      throw err;
    }
  }

  async #lookup(server: ServerName): Promise<[Target, number]> {
    const host = hostOf(server);
    const port = portOf(server);
    if (port !== undefined) {
      await this.checkPublic(host);
      return [{ host, port, via: "explicitPort" }, MIN_CACHE_MS];
    }
    // 1. Well-known, fetched from S itself, no redirects.
    let hostOk = true;
    try {
      await this.checkPublic(host);
    } catch {
      hostOk = false;
    }
    if (hostOk) {
      const found = await this.#wellKnown(host);
      if (found) {
        await this.checkPublic(found[0].host);
        return found;
      }
    }
    // 2. SRV.
    let srv:
      | {
          records: { priority: number; weight: number; port: number; target: string }[];
          ttlS: number;
        }
      | undefined;
    try {
      srv = await this.#dns.srv(`_hail._tcp.${host}`);
    } catch {
      srv = undefined;
    }
    if (srv && srv.records.length > 0) {
      const records = [...srv.records].sort(
        (a, b) => a.priority - b.priority || b.weight - a.weight,
      );
      let last: unknown;
      for (const r of records) {
        try {
          await this.checkPublic(r.target);
          return [{ host: r.target, port: r.port, via: "srv" }, clamp(srv.ttlS * 1000)];
        } catch (e) {
          last = e;
        }
      }
      throw last;
    }
    // 3. S:443.
    await this.checkPublic(host);
    return [{ host, port: 443, via: "default" }, MIN_CACHE_MS];
  }

  async #wellKnown(host: string): Promise<[Target, number] | undefined> {
    let answer: Awaited<ReturnType<Http["send"]>>;
    try {
      answer = await this.#http.send({
        method: "GET",
        url: `https://${host}${WELL_KNOWN_PATH}`,
        headers: { Accept: "application/json" },
        body: new Uint8Array(),
      });
    } catch {
      return undefined;
    }
    // Anything but 200, a redirect included, means no delegation.
    if (answer.status !== 200) return undefined;
    let doc: unknown;
    try {
      doc = JSON.parse(fromUtf8(answer.body));
    } catch {
      return undefined;
    }
    if (!isObject(doc) || !isIdentifier("serverName", doc["hail.server"])) return undefined;
    const delegated = doc["hail.server"] as ServerName;
    const ttl = clamp(maxAgeMs(answer.headers["cache-control"]) ?? 0);
    return [{ host: hostOf(delegated), port: portOf(delegated) ?? 443, via: "wellKnown" }, ttl];
  }
}

export { HailError };

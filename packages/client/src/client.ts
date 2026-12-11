/**
 * Signed federation requests (spec/09).
 */
import {
  type AgentCard,
  type ConversationEvents,
  type ConversationId,
  type ConversationState,
  FEDERATION_PREFIX,
  fromUtf8,
  HailError,
  type HailParams,
  type Handle,
  type HandleUpdate,
  isIdentifier,
  isObject,
  type Knock,
  type KnockStatus,
  type Opaque,
  type PrincipalId,
  type Resolve,
  type ServerInfo,
  type ServerKeys,
  type ServerName,
  type SigningKey,
  serverNameOf,
  type Transaction,
  type TransactionResult,
  utf8,
  verifyCard,
  verifyServerKeys,
} from "@hailprotocol/core";
import { signRequest } from "@hailprotocol/signature";
import { baseUrl, Discovery } from "./discovery.ts";
import { type Clock, type Dns, type Http, type HttpResponse, systemClock } from "./net.ts";

/** Percent encodes one path segment: everything but RFC 3986 unreserved characters. */
export function encodePath(segment: string): string {
  return encodeURIComponent(segment).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/** Longest time a handle to principal mapping is kept (spec/04 Section 2). */
export const RESOLVE_CACHE_MS = 60 * 60 * 1000;

/** The other server answered with something that is not what the spec says. */
export class BadAnswerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BadAnswerError";
  }
}

/** Options of `HailClient`. */
export interface ClientOptions {
  /** This server's signing key. Its server name is the `Hail-Origin`. */
  key: SigningKey;
  http: Http;
  /** Prepared discovery; built from `http`, `dns` and `clock` when absent. */
  discovery?: Discovery;
  /** Needed when `discovery` is absent. */
  dns?: Dns;
  clock?: Clock;
  /** Operator exception for testing, passed to the discovery built here. */
  allowNonPublic?: Iterable<string>;
}

function remoteError(answer: HttpResponse): HailError {
  try {
    const body = JSON.parse(fromUtf8(answer.body));
    if (isObject(body) && typeof body.code === "string" && typeof body.message === "string") {
      return HailError.fromBody(body as { code: string; message: string }, answer.status);
    }
  } catch {
    // fall through
  }
  return new HailError("X_UNPARSED_ERROR", fromUtf8(answer.body.slice(0, 200)).slice(0, 200), {
    status: answer.status,
  });
}

/** A homeserver's client for the federation API of other servers. */
export class HailClient {
  readonly key: SigningKey;
  readonly discovery: Discovery;
  readonly #http: Http;
  readonly #clock: Clock;
  readonly #keys = new Map<string, ServerKeys>();
  readonly #resolved = new Map<string, { answer: Resolve; until: number }>();

  constructor(options: ClientOptions) {
    this.key = options.key;
    this.#http = options.http;
    this.#clock = options.clock ?? systemClock;
    if (options.discovery) this.discovery = options.discovery;
    else {
      if (!options.dns) throw new TypeError("HailClient needs dns or discovery");
      this.discovery = new Discovery({
        http: options.http,
        dns: options.dns,
        clock: this.#clock,
        ...(options.allowNonPublic ? { allowNonPublic: options.allowNonPublic } : {}),
      });
    }
  }

  /** This server's name. */
  get serverName(): ServerName {
    return this.key.server;
  }

  /**
   * Sends a request to `server` and returns the raw answer. `path` is relative
   * to `/_hail/federation/v1/` and already encoded. Signed requests carry the
   * five headers of spec/05 Section 3 with `Hail-Destination` set to the
   * server name, not the delegated host.
   */
  async request(
    server: ServerName,
    method: string,
    path: string,
    body?: unknown,
    signed = true,
  ): Promise<HttpResponse> {
    const target = await this.discovery.locate(server);
    const url = `${baseUrl(target)}${FEDERATION_PREFIX}/${path}`;
    const bytes = body === undefined ? new Uint8Array() : utf8(JSON.stringify(body));
    const headers: Record<string, string> = { Accept: "application/json" };
    if (bytes.length > 0) headers["Content-Type"] = "application/json";
    if (signed) {
      const h = signRequest(
        { method, targetUri: url, body: bytes, destination: server },
        this.key,
        { nowS: Math.floor(this.#clock.nowMs() / 1000) },
      );
      Object.assign(headers, h);
    }
    return this.#http.send({ method, url, headers, body: bytes });
  }

  async #call<T>(
    server: ServerName,
    method: string,
    path: string,
    body?: unknown,
    signed = true,
  ): Promise<T> {
    const answer = await this.request(server, method, path, body, signed);
    if (answer.status < 200 || answer.status >= 300) throw remoteError(answer);
    try {
      return JSON.parse(fromUtf8(answer.body)) as T;
    } catch (e) {
      throw new BadAnswerError(`answer is not JSON: ${(e as Error).message}`);
    }
  }

  /** `GET server`. */
  serverInfo(server: ServerName): Promise<ServerInfo> {
    return this.#call(server, "GET", "server", undefined, false);
  }

  /** The verified key document of `server`, cached until `validUntilTs`. */
  async keys(server: ServerName): Promise<ServerKeys> {
    const now = this.#clock.nowMs();
    const hit = this.#keys.get(server);
    if (hit && now <= hit.validUntilTs) return hit;
    const doc = verifyServerKeys(
      await this.#call<unknown>(server, "GET", "keys", undefined, false),
      server,
    );
    if (doc.validUntilTs < now)
      throw new BadAnswerError(`key document of ${server} is out of date`);
    this.#keys.set(server, doc);
    return doc;
  }

  /** Drops a cached key document. */
  forgetKeys(server: ServerName): void {
    this.#keys.delete(server);
  }

  /**
   * `GET resolve/{handle}`, cached for at most an hour. A moved handle throws
   * `HAIL_HANDLE_MOVED` with the new handle in `HailError.handle`; a new
   * handle on another server is treated as `HAIL_NOT_FOUND` (spec/04
   * Section 2). Errors are never cached.
   */
  async resolve(handle: Handle): Promise<Resolve> {
    const now = this.#clock.nowMs();
    const hit = this.#resolved.get(handle);
    if (hit && now < hit.until) return hit.answer;
    this.#resolved.delete(handle);
    const server = serverNameOf(handle);
    let answer: Resolve;
    try {
      answer = await this.#call<Resolve>(server, "GET", `resolve/${encodePath(handle)}`);
    } catch (e) {
      if (
        e instanceof HailError &&
        e.code === "HAIL_HANDLE_MOVED" &&
        !(
          typeof e.handle === "string" &&
          isIdentifier("handle", e.handle) &&
          serverNameOf(e.handle as Handle) === server &&
          e.handle !== handle
        )
      ) {
        throw new HailError("HAIL_NOT_FOUND", "Not found", { status: 404 });
      }
      throw e;
    }
    if (
      answer.handle !== handle ||
      typeof answer.principalId !== "string" ||
      serverNameOf(answer.principalId) !== server
    ) {
      throw new BadAnswerError("resolve answer names another principal");
    }
    this.#resolved.set(handle, { answer, until: now + RESOLVE_CACHE_MS });
    return answer;
  }

  /** Drops the cached `resolve` answer of `handle`. */
  forget(handle: Handle): void {
    this.#resolved.delete(handle);
  }

  /** Drops every cached `resolve` answer that names `principal`. */
  forgetPrincipal(principal: PrincipalId): void {
    for (const [handle, hit] of this.#resolved)
      if (hit.answer.principalId === principal) this.#resolved.delete(handle);
  }

  /** `POST principals/{id}/handle` on the server of `principal` peers (spec/09 Section 6). */
  async handleUpdate(server: ServerName, update: HandleUpdate): Promise<void> {
    await this.#call(server, "POST", `principals/${encodePath(update.principalId)}/handle`, update);
  }

  /** `GET principals/{id}/card`, signed, checked against the server key. */
  async card(principal: PrincipalId): Promise<{ card: AgentCard; params: HailParams }> {
    const server = serverNameOf(principal);
    const card = await this.#call<AgentCard>(
      server,
      "GET",
      `principals/${encodePath(principal)}/card`,
    );
    const params = verifyCard(card, await this.keys(server), this.#clock.nowMs());
    if (params.principalId !== principal) throw new BadAnswerError("card names another principal");
    return { card, params };
  }

  /** `POST knock` on the server of `knock.to`. */
  knock(knock: Knock): Promise<KnockStatus> {
    return this.#call(serverNameOf(knock.to), "POST", "knock", knock);
  }

  /** `GET knock/{knockId}`. */
  knockStatus(server: ServerName, knockId: Opaque): Promise<KnockStatus> {
    return this.#call(server, "GET", `knock/${encodePath(knockId)}`);
  }

  /** `PUT send/{txnId}`. */
  send(server: ServerName, txnId: string, transaction: Transaction): Promise<TransactionResult> {
    return this.#call(server, "PUT", `send/${encodePath(txnId)}`, transaction);
  }

  /** `GET conversations/{id}/events` on the conversation host. */
  events(conversation: ConversationId, from: number, limit: number): Promise<ConversationEvents> {
    return this.#call(
      serverNameOf(conversation),
      "GET",
      `conversations/${encodePath(conversation)}/events?from=${from}&limit=${limit}`,
    );
  }

  /** `GET conversations/{id}/state` on the conversation host. */
  state(conversation: ConversationId): Promise<ConversationState> {
    return this.#call(
      serverNameOf(conversation),
      "GET",
      `conversations/${encodePath(conversation)}/state`,
    );
  }
}

/**
 * The federation API as one function from a Fetch API `Request` to a
 * `Response`, not tied to any framework (spec/09). Hono, Deno, Bun, workers
 * and the Node adapter in this package all call it the same way.
 */
import {
  A2A_PREFIX,
  FEDERATION_PREFIX,
  fromUtf8,
  HailError,
  hailError,
  type ServerName,
  WELL_KNOWN_PATH,
} from "@hailprotocol/core";
import { asHailError, type Homeserver } from "./homeserver.ts";

/** Largest body accepted on `PUT send`. */
export const MAX_BODY = 1024 * 1024;

/** A federation API handler. */
export type FetchHandler = (request: Request) => Promise<Response>;

function json(status: number, value: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function errorResponse(e: unknown): Response {
  const err = e instanceof HailError ? e : asHailError(e, "HAIL_BAD_REQUEST");
  const headers: Record<string, string> = {};
  if (err.retryAfterMs !== undefined)
    headers["retry-after"] = String(Math.ceil(err.retryAfterMs / 1000));
  return json(err.status, err.toBody(), headers);
}

function parseJson(body: Uint8Array): unknown {
  try {
    return JSON.parse(fromUtf8(body));
  } catch (e) {
    throw hailError("HAIL_BAD_REQUEST", `body is not JSON: ${(e as Error).message}`);
  }
}

function txnIdOk(id: string): boolean {
  return /^[A-Za-z0-9._~-]{1,64}$/.test(id);
}

/** Options of `federationHandler`. */
export interface HandlerOptions {
  /**
   * Host the client used, when the `Request` URL does not carry it (behind a
   * proxy that rewrites the URL, for example). Defaults to the `Host` header,
   * then the URL host. RFC 9421 `@target-uri` is rebuilt as
   * `https://<host><original path and query>`.
   */
  hostOf?: (request: Request) => string;
  /** Serve only `/.well-known/hail/server` (for the server name host when the API lives elsewhere). */
  wellKnownOnly?: boolean;
}

/**
 * The handler of a homeserver: well-known, `/_hail/federation/v1/*` and the
 * A2A entry point. Unknown paths answer 404 `HAIL_NOT_FOUND`.
 */
export function federationHandler(hs: Homeserver, options: HandlerOptions = {}): FetchHandler {
  return async (request) => {
    try {
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method.toUpperCase();
      if (path === WELL_KNOWN_PATH && method === "GET") {
        return json(
          200,
          { "hail.server": hs.config.apiHost },
          { "cache-control": "max-age=86400" },
        );
      }
      if (options.wellKnownOnly) throw hailError("HAIL_NOT_FOUND", "Not found");
      const body = new Uint8Array(await request.arrayBuffer());
      if (body.length > MAX_BODY) throw hailError("HAIL_TOO_LARGE", "Body over 1 MiB");
      const host = options.hostOf?.(request) ?? request.headers.get("host") ?? url.host;
      const signed = (): Promise<ServerName> =>
        hs.authenticate(method, host, `${path}${url.search}`, request.headers, body);

      if (path.startsWith(`${A2A_PREFIX}/`) && method === "POST") {
        // A request that says it comes from a Hail server must prove it; it
        // never falls back to a bare caller (spec/10 Section 3.1).
        if (request.headers.has("hail-origin") || request.headers.has("signature")) await signed();
        const principal = decodeURIComponent(path.slice(A2A_PREFIX.length + 1));
        return json(200, await hs.a2aSend(principal, parseJson(body)));
      }
      if (!path.startsWith(`${FEDERATION_PREFIX}/`)) throw hailError("HAIL_NOT_FOUND", "Not found");
      const segs = path
        .slice(FEDERATION_PREFIX.length + 1)
        .split("/")
        .map((s) => decodeURIComponent(s));
      const route = `${method} ${segs[0]}${segs.length > 1 ? `/${segs.slice(2).join("/") || (segs.length === 2 ? "{}" : "")}` : ""}`;

      switch (route) {
        case "GET server":
          return json(200, hs.serverInfo());
        case "GET keys":
          return json(200, hs.keysDocument());
        case "GET resolve/{}":
          return json(200, await hs.answerResolve(segs[1] as string, await signed()));
        case "GET principals/card": {
          // The signature is optional here; a bad one is still an error.
          const origin = request.headers.has("signature") ? await signed() : undefined;
          return json(200, await hs.answerCard(segs[1] as string, origin));
        }
        case "POST principals/handle":
          return json(
            200,
            await hs.receiveHandleUpdate(await signed(), segs[1] as string, parseJson(body)),
          );
        case "POST knock":
          if (segs.length !== 1) break;
          return json(202, await hs.receiveKnock(await signed(), parseJson(body)));
        case "GET knock/{}":
          return json(200, await hs.answerKnockStatus(await signed(), segs[1] as string));
        case "PUT send/{}": {
          const origin = await signed();
          const txn = segs[1] as string;
          if (!txnIdOk(txn))
            throw hailError("HAIL_BAD_REQUEST", "txnId must be 1 to 64 of A-Z a-z 0-9 . _ ~ -");
          return json(200, await hs.receiveTransaction(origin, txn, parseJson(body)));
        }
        case "GET conversations/events": {
          const from = Number(url.searchParams.get("from") ?? 0);
          const limit = Number(url.searchParams.get("limit") ?? 100);
          if (!Number.isInteger(from) || from < 0 || !Number.isInteger(limit))
            throw hailError("HAIL_BAD_REQUEST", "from and limit must be integers");
          return json(200, await hs.answerEvents(await signed(), segs[1] as string, from, limit));
        }
        case "GET conversations/state":
          return json(200, await hs.answerState(await signed(), segs[1] as string));
        case "GET media/{}":
          break;
        default:
          if (method === "GET" && segs[0] === "media" && segs.length === 3) {
            await signed();
            // This package keeps no files yet.
            throw hailError("HAIL_NOT_FOUND", "Not found");
          }
      }
      throw hailError("HAIL_NOT_FOUND", "Not found");
    } catch (e) {
      return errorResponse(e);
    }
  };
}

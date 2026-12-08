/**
 * Node.js `http` and `https` adapter. Use it as the request listener of
 * `http.createServer` or `https.createServer`, or mount it in Express or
 * Fastify through their raw Node request and response.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import type { FetchHandler } from "./handler.ts";
import { MAX_BODY } from "./handler.ts";

/** Options of `nodeListener`. */
export interface NodeListenerOptions {
  /** Trust `X-Forwarded-Host` from a proxy in front. Default false. */
  trustForwardedHost?: boolean;
}

/** A Node request listener that calls a fetch handler. */
export function nodeListener(
  handler: FetchHandler,
  options: NodeListenerOptions = {},
): (req: IncomingMessage, res: ServerResponse) => void {
  return (req, res) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let tooLarge = false;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY + 1) tooLarge = true;
      else chunks.push(c);
    });
    req.on("end", () => {
      void (async () => {
        const forwarded = options.trustForwardedHost ? req.headers["x-forwarded-host"] : undefined;
        const host =
          (Array.isArray(forwarded) ? forwarded[0] : forwarded) ?? req.headers.host ?? "localhost";
        const headers = new Headers();
        for (const [k, v] of Object.entries(req.headers)) {
          if (v === undefined) continue;
          for (const one of Array.isArray(v) ? v : [v]) headers.append(k, one);
        }
        headers.set("host", host);
        const method = req.method ?? "GET";
        const init: RequestInit = { method, headers };
        const body = tooLarge ? new Uint8Array(MAX_BODY + 1) : Buffer.concat(chunks);
        if (method !== "GET" && method !== "HEAD") init.body = body as BodyInit;
        try {
          const answer = await handler(new Request(`https://${host}${req.url ?? "/"}`, init));
          const out: Record<string, string> = {};
          answer.headers.forEach((v, k) => {
            out[k] = v;
          });
          res.writeHead(answer.status, out);
          res.end(Buffer.from(await answer.arrayBuffer()));
        } catch (e) {
          res.writeHead(500, { "content-type": "application/json" });
          res.end(JSON.stringify({ code: "X_INTERNAL", message: (e as Error).message }));
        }
      })();
    });
  };
}

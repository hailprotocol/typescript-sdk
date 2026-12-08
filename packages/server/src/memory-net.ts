/**
 * An in memory network for tests: HTTPS hosts backed by fetch handlers and a
 * fake DNS with address and SRV records.
 */
import type {
  Dns,
  Http,
  HttpRequest,
  HttpResponse,
  SrvAnswer,
  SrvRecord,
} from "@hailprotocol/client";
import type { FetchHandler } from "./handler.ts";

/** Hosts, addresses and SRV records, all in memory. */
export class MemoryNet implements Http, Dns {
  readonly #hosts = new Map<string, FetchHandler>();
  readonly #addresses = new Map<string, string[]>();
  readonly #srv = new Map<string, SrvAnswer>();
  readonly #log: string[] = [];

  /** Serves `handler` at `authority` (`host` or `host:port`) with address `ip`. */
  serve(authority: string, ip: string, handler: FetchHandler): void {
    this.#hosts.set(authority, handler);
    this.setAddress(authority.split(":")[0] as string, ip);
  }

  /** Sets the address of a host. */
  setAddress(host: string, ip: string): void {
    this.#addresses.set(host, [ip]);
  }

  /** Adds an SRV record set. */
  setSrv(name: string, records: SrvRecord[], ttlS: number): void {
    this.#srv.set(name, { records, ttlS });
  }

  /** Every request sent so far, as `METHOD url`. */
  log(): string[] {
    return [...this.#log];
  }

  async send(request: HttpRequest): Promise<HttpResponse> {
    this.#log.push(`${request.method} ${request.url}`);
    if (!request.url.startsWith("https://")) throw new Error("only https");
    const url = new URL(request.url);
    const authority = url.port ? `${url.hostname}:${url.port}` : url.hostname;
    const handler = this.#hosts.get(authority);
    if (!handler) throw new Error(`connection refused: ${authority}`);
    const init: RequestInit = {
      method: request.method,
      headers: { ...request.headers, host: authority },
    };
    if (request.body.length > 0) init.body = request.body as BodyInit;
    const answer = await handler(new Request(request.url, init));
    const headers: Record<string, string> = {};
    answer.headers.forEach((v, k) => {
      headers[k] = v;
    });
    return { status: answer.status, headers, body: new Uint8Array(await answer.arrayBuffer()) };
  }

  async srv(name: string): Promise<SrvAnswer> {
    return this.#srv.get(name) ?? { records: [], ttlS: 0 };
  }

  async addresses(host: string): Promise<string[]> {
    const a = this.#addresses.get(host);
    if (!a) throw new Error(`NXDOMAIN ${host}`);
    return a;
  }
}

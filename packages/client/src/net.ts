/**
 * Transport, DNS and clock seams. The client reaches the network only
 * through these, so tests can run whole federations in memory and an
 * embedding server can bring its own HTTP stack.
 */

/** An outgoing HTTP request. `url` is absolute, `https://host[:port]/path`. */
export interface HttpRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: Uint8Array;
}

/** An HTTP answer. Header names are lower case. */
export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
}

/**
 * Sends HTTPS requests. Implementations MUST NOT follow redirects and MUST
 * check that the certificate is valid for the host in the URL (spec/04).
 */
export interface Http {
  send(request: HttpRequest): Promise<HttpResponse>;
}

/** One SRV record. */
export interface SrvRecord {
  priority: number;
  weight: number;
  port: number;
  /** Target host without the trailing dot. */
  target: string;
}

/** Answer of an SRV lookup. */
export interface SrvAnswer {
  records: SrvRecord[];
  /** Smallest TTL in seconds. */
  ttlS: number;
}

/** DNS lookups used by discovery. */
export interface Dns {
  /** SRV records of a name such as `_hail._tcp.example.com`; empty when there are none. */
  srv(name: string): Promise<SrvAnswer>;
  /** IPv4 and IPv6 addresses of a host. */
  addresses(host: string): Promise<string[]>;
}

/** Milliseconds since the Unix epoch. */
export interface Clock {
  nowMs(): number;
}

/** The system clock. */
export const systemClock: Clock = { nowMs: () => Date.now() };

/** A clock that moves only when told to. */
export class ManualClock implements Clock {
  #now: number;
  constructor(nowMs: number) {
    this.#now = nowMs;
  }
  nowMs(): number {
    return this.#now;
  }
  /** Moves the clock forward. */
  advance(ms: number): void {
    this.#now += ms;
  }
  /** Sets the clock. */
  set(nowMs: number): void {
    this.#now = nowMs;
  }
}

/**
 * `Http` over the Fetch API (Node 22 and later, browsers, Deno, Bun).
 * Redirects are returned, never followed.
 */
export function fetchHttp(fetchFn: typeof fetch = globalThis.fetch): Http {
  return {
    async send(request) {
      const init: RequestInit = {
        method: request.method,
        headers: request.headers,
        redirect: "manual",
      };
      if (request.body.length > 0) init.body = request.body as BodyInit;
      const answer = await fetchFn(request.url, init);
      const headers: Record<string, string> = {};
      answer.headers.forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
      return { status: answer.status, headers, body: new Uint8Array(await answer.arrayBuffer()) };
    },
  };
}

function v4(text: string): number[] | undefined {
  const parts = text.split(".");
  if (parts.length !== 4) return undefined;
  const out = parts.map((p) => (/^[0-9]{1,3}$/.test(p) ? Number(p) : Number.NaN));
  return out.every((n) => n >= 0 && n <= 255) ? out : undefined;
}

function v6(text: string): number[] | undefined {
  let s = text.toLowerCase();
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  if (!/^[0-9a-f:.]+$/.test(s) || s.split("::").length > 2) return undefined;
  if (s.includes(".")) {
    // An embedded IPv4 address becomes the last two groups.
    const lastColon = s.lastIndexOf(":");
    const four = v4(s.slice(lastColon + 1));
    if (!four) return undefined;
    const [a, b, c, d] = four as [number, number, number, number];
    s = `${s.slice(0, lastColon + 1)}${(a * 256 + b).toString(16)}:${(c * 256 + d).toString(16)}`;
  }
  const [head, rest] = s.includes("::") ? (s.split("::") as [string, string]) : [s, undefined];
  const parse = (x: string) =>
    x === ""
      ? []
      : x.split(":").map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? Number.parseInt(h, 16) : Number.NaN));
  const a = parse(head);
  const b = rest === undefined ? [] : parse(rest);
  const fill = 8 - a.length - b.length;
  if (rest === undefined ? fill !== 0 : fill < 1) return undefined;
  const groups = [...a, ...new Array(rest === undefined ? 0 : fill).fill(0), ...b];
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff)
    ? groups
    : undefined;
}

function v4NonPublic(o: number[]): boolean {
  const [a, b, c] = o as [number, number, number, number];
  return (
    a === 0 || // this network
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) || // shared address space
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) || // IETF protocol assignments
    (a === 192 && b === 0 && c === 2) || // documentation
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) || // benchmarking
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224 // multicast, reserved, broadcast
  );
}

/**
 * True for addresses Hail refuses to connect to (spec/04 rule 3): loopback,
 * link local, private (RFC 1918, RFC 4193), shared, documentation,
 * multicast and other ranges that are not public. Text that is not an IP
 * address counts as non public.
 */
export function isNonPublic(ip: string): boolean {
  const four = v4(ip);
  if (four) return v4NonPublic(four);
  const g = v6(ip);
  if (!g) return true;
  const [g0, g1, , , , g5, g6, g7] = g as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  if (g.every((x) => x === 0)) return true; // unspecified
  if (g.slice(0, 7).every((x) => x === 0) && g7 === 1) return true; // loopback
  if (g.slice(0, 5).every((x) => x === 0) && g5 === 0xffff)
    return v4NonPublic([g6 >> 8, g6 & 255, g7 >> 8, g7 & 255]); // mapped
  if ((g0 & 0xfe00) === 0xfc00) return true; // unique local
  if ((g0 & 0xffc0) === 0xfe80) return true; // link local
  if ((g0 & 0xffc0) === 0xfec0) return true; // site local
  if ((g0 & 0xff00) === 0xff00) return true; // multicast
  if (g0 === 0x2001 && g1 === 0x0db8) return true; // documentation
  if (g0 === 0x0064 && g1 === 0xff9b) return true; // NAT64
  if (g0 === 0x0100 && g.slice(1, 4).every((x) => x === 0)) return true; // discard
  return false;
}

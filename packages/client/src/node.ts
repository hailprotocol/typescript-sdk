/**
 * Node.js DNS for discovery, kept out of the main entry so the rest of the
 * client also runs in browsers.
 */
import { promises as dns } from "node:dns";
import type { Dns } from "./net.ts";

/** `Dns` over `node:dns`. A name without SRV records answers an empty list. */
export function nodeDns(resolver: dns.Resolver = new dns.Resolver()): Dns {
  return {
    async srv(name) {
      try {
        const records = await resolver.resolveSrv(name);
        return {
          records: records.map((r) => ({
            priority: r.priority,
            weight: r.weight,
            port: r.port,
            target: r.name.replace(/\.$/, ""),
          })),
          // node:dns does not report TTLs for SRV; the cache clamps this to 1 hour.
          ttlS: 0,
        };
      } catch (e) {
        const code = (e as { code?: string }).code;
        if (code === "ENOTFOUND" || code === "ENODATA") return { records: [], ttlS: 0 };
        throw e;
      }
    },
    async addresses(host) {
      const [a, aaaa] = await Promise.allSettled([
        resolver.resolve4(host),
        resolver.resolve6(host),
      ]);
      const out = [
        ...(a.status === "fulfilled" ? a.value : []),
        ...(aaaa.status === "fulfilled" ? aaaa.value : []),
      ];
      if (out.length === 0) throw new Error(`NXDOMAIN ${host}`);
      return out;
    },
  };
}

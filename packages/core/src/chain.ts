/**
 * Delegation chains (spec/06 Section 2, spec/08 Section 6).
 */
import type { PrincipalId } from "./id.ts";

/** `chain` of an event caused by delegation. */
export interface Chain {
  /** Equals the length of `via`. */
  hops: number;
  /** Principal who started the work. Never changes along the chain. */
  root: PrincipalId;
  /** Agents the work passed through, in order. */
  via: PrincipalId[];
}

/** Most hops a chain may have. */
export const MAX_HOPS = 4;

/** Why a chain is refused with `HAIL_CHAIN_TOO_DEEP` (or `HAIL_BAD_EVENT` for `hops` not matching), or `undefined` when it is fine. */
export function chainProblem(
  chain: Chain,
): { code: "HAIL_CHAIN_TOO_DEEP" | "HAIL_BAD_EVENT"; message: string } | undefined {
  if (chain.hops !== chain.via.length)
    return { code: "HAIL_BAD_EVENT", message: "chain.hops must equal the length of chain.via" };
  if (chain.via.length > MAX_HOPS)
    return { code: "HAIL_CHAIN_TOO_DEEP", message: `More than ${MAX_HOPS} hops` };
  if (new Set(chain.via).size !== chain.via.length)
    return { code: "HAIL_CHAIN_TOO_DEEP", message: "A principal appears twice in the chain" };
  return undefined;
}

/** The chain for the next hop: `agent` is appended to `via`, `root` stays. */
export function extendChain(
  chain: Chain | undefined,
  root: PrincipalId,
  agent: PrincipalId,
): Chain {
  const via = [...(chain?.via ?? []), agent];
  return { hops: via.length, root: chain?.root ?? root, via };
}

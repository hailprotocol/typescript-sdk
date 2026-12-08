/**
 * RFC 8785 JSON Canonicalization Scheme.
 *
 * ECMAScript `JSON.stringify` already serializes strings and numbers the way
 * RFC 8785 Section 3.2.2 asks, so this only sorts object members by their
 * UTF-16 code units and refuses values JSON cannot carry.
 */

/** Any JSON value. */
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** A JSON object. */
export type JsonObject = { [key: string]: Json };

/** Serializes a JSON value with JCS. Object members whose value is `undefined` are skipped. */
export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) throw new TypeError("JCS: number is not finite");
      return JSON.stringify(value);
    case "string":
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) {
        return `[${value.map((v) => canonicalize(v === undefined ? null : v)).join(",")}]`;
      }
      const record = value as Record<string, unknown>;
      // Array.prototype.sort without a comparator compares UTF-16 code units,
      // which is the order RFC 8785 Section 3.2.3 asks for.
      const keys = Object.keys(record).sort();
      const members: string[] = [];
      for (const key of keys) {
        const v = record[key];
        if (v === undefined) continue;
        members.push(`${JSON.stringify(key)}:${canonicalize(v)}`);
      }
      return `{${members.join(",")}}`;
    }
    default:
      throw new TypeError(`JCS: cannot serialize ${typeof value}`);
  }
}

/** True for a plain JSON object (not null, not an array). */
export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Deep copy of a JSON value. */
export function clone<T>(value: T): T {
  return structuredClone(value);
}

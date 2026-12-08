/**
 * JSON Schema checks with the schemas of the specification.
 *
 * This is a small interpreter for the subset of JSON Schema 2020-12 the Hail
 * schemas use. The tests compare its verdict with Ajv on every example,
 * vector and document block of the specification.
 */
import { SCHEMA_BASE } from "./constants.ts";
import { isObject } from "./jcs.ts";
import { SCHEMAS } from "./schemas.generated.ts";

type Schema = boolean | Record<string, unknown>;

/** One reason a value does not match. */
export interface SchemaIssue {
  /** JSON pointer of the value. */
  path: string;
  /** What is wrong. */
  message: string;
}

function equal(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a))
    return Array.isArray(b) && a.length === b.length && a.every((x, i) => equal(x, b[i]));
  if (isObject(a) && isObject(b)) {
    const ka = Object.keys(a);
    return (
      ka.length === Object.keys(b).length &&
      ka.every((k) => Object.hasOwn(b, k) && equal(a[k], b[k]))
    );
  }
  return false;
}

function typeOk(type: string, v: unknown): boolean {
  switch (type) {
    case "string":
      return typeof v === "string";
    case "number":
      return typeof v === "number" && Number.isFinite(v);
    case "integer":
      return typeof v === "number" && Number.isInteger(v);
    case "boolean":
      return typeof v === "boolean";
    case "null":
      return v === null;
    case "array":
      return Array.isArray(v);
    case "object":
      return isObject(v);
    default:
      return false;
  }
}

/** Validates values against the Hail schemas, or any set of schemas with `$id`. */
export class SchemaSet {
  readonly #byId = new Map<string, Schema>();
  readonly #regex = new Map<string, RegExp>();

  constructor(schemas: Record<string, unknown> = SCHEMAS) {
    for (const [id, s] of Object.entries(schemas)) this.#byId.set(id, s as Schema);
  }

  /** Names of the loaded schemas, relative to the base, without `.json`. */
  names(): string[] {
    return [...this.#byId.keys()]
      .filter((k) => k.startsWith(SCHEMA_BASE))
      .map((k) => k.slice(SCHEMA_BASE.length, -5));
  }

  /**
   * Issues of `value` against the schema `name`: a file name such as `event` or
   * `content/hail.task.status`, or a reference such as `common.json#/$defs/handle`.
   */
  check(name: string, value: unknown): SchemaIssue[] {
    const ref = name.includes("#") || name.endsWith(".json") ? name : `${name}.json`;
    const { schema, base } = this.#resolve(ref, SCHEMA_BASE);
    const issues: SchemaIssue[] = [];
    this.#check(schema, value, base, "", issues);
    return issues;
  }

  /** True when `value` matches `name`. */
  valid(name: string, value: unknown): boolean {
    return this.check(name, value).length === 0;
  }

  #resolve(ref: string, base: string): { schema: Schema; base: string } {
    const url = new URL(ref, base);
    const fragment = decodeURIComponent(url.hash.slice(1));
    url.hash = "";
    const doc = this.#byId.get(url.href);
    if (doc === undefined) throw new Error(`unknown schema ${url.href}`);
    let node: unknown = doc;
    if (fragment) {
      for (const raw of fragment.split("/").slice(1)) {
        const key = raw.replaceAll("~1", "/").replaceAll("~0", "~");
        if (!isObject(node) || !(key in node)) throw new Error(`no ${fragment} in ${url.href}`);
        node = node[key];
      }
    }
    return { schema: node as Schema, base: url.href };
  }

  #pattern(p: string): RegExp {
    let re = this.#regex.get(p);
    if (!re) {
      re = new RegExp(p, "u");
      this.#regex.set(p, re);
    }
    return re;
  }

  #ok(schema: Schema, v: unknown, base: string): boolean {
    const issues: SchemaIssue[] = [];
    this.#check(schema, v, base, "", issues);
    return issues.length === 0;
  }

  #check(schema: Schema, v: unknown, base: string, path: string, out: SchemaIssue[]): void {
    if (schema === true) return;
    if (schema === false) {
      out.push({ path, message: "no value is allowed here" });
      return;
    }
    const s = schema;
    const fail = (message: string, at = path) => out.push({ path: at, message });

    if (typeof s.$ref === "string") {
      const r = this.#resolve(s.$ref, base);
      this.#check(r.schema, v, r.base, path, out);
    }
    if (s.type !== undefined) {
      const types = Array.isArray(s.type) ? (s.type as string[]) : [s.type as string];
      if (!types.some((t) => typeOk(t, v))) fail(`must be ${types.join(" or ")}`);
    }
    if ("const" in s && !equal(v, s.const)) fail(`must be ${JSON.stringify(s.const)}`);
    if (Array.isArray(s.enum) && !s.enum.some((e) => equal(v, e)))
      fail(`must be one of ${JSON.stringify(s.enum)}`);

    if (typeof v === "string") {
      const length = [...v].length;
      if (typeof s.minLength === "number" && length < s.minLength)
        fail(`must have at least ${s.minLength} characters`);
      if (typeof s.maxLength === "number" && length > s.maxLength)
        fail(`must have at most ${s.maxLength} characters`);
      if (typeof s.pattern === "string" && !this.#pattern(s.pattern).test(v))
        fail(`must match ${s.pattern}`);
    }
    if (typeof v === "number") {
      if (typeof s.minimum === "number" && v < s.minimum) fail(`must be at least ${s.minimum}`);
      if (typeof s.maximum === "number" && v > s.maximum) fail(`must be at most ${s.maximum}`);
      if (typeof s.exclusiveMinimum === "number" && v <= s.exclusiveMinimum)
        fail(`must be above ${s.exclusiveMinimum}`);
      if (typeof s.exclusiveMaximum === "number" && v >= s.exclusiveMaximum)
        fail(`must be below ${s.exclusiveMaximum}`);
    }
    if (isObject(v)) {
      const keys = Object.keys(v);
      if (Array.isArray(s.required))
        for (const k of s.required as string[]) if (!Object.hasOwn(v, k)) fail(`${k} is required`);
      if (typeof s.minProperties === "number" && keys.length < s.minProperties)
        fail(`must have at least ${s.minProperties} members`);
      if (typeof s.maxProperties === "number" && keys.length > s.maxProperties)
        fail(`must have at most ${s.maxProperties} members`);
      if (isObject(s.dependentRequired)) {
        for (const [k, deps] of Object.entries(s.dependentRequired)) {
          if (Object.hasOwn(v, k))
            for (const d of deps as string[])
              if (!Object.hasOwn(v, d)) fail(`${d} is required with ${k}`);
        }
      }
      const props = isObject(s.properties) ? s.properties : {};
      const patterns = isObject(s.patternProperties) ? s.patternProperties : {};
      for (const k of keys) {
        const at = `${path}/${k.replaceAll("~", "~0").replaceAll("/", "~1")}`;
        let known = false;
        if (Object.hasOwn(props, k)) {
          known = true;
          this.#check(props[k] as Schema, v[k], base, at, out);
        }
        for (const [p, ps] of Object.entries(patterns)) {
          if (this.#pattern(p).test(k)) {
            known = true;
            this.#check(ps as Schema, v[k], base, at, out);
          }
        }
        if (!known && s.additionalProperties !== undefined)
          this.#check(s.additionalProperties as Schema, v[k], base, at, out);
        if (s.propertyNames !== undefined && !this.#ok(s.propertyNames as Schema, k, base))
          fail(`member name ${JSON.stringify(k)} is not allowed`);
      }
    }
    if (Array.isArray(v)) {
      if (typeof s.minItems === "number" && v.length < s.minItems)
        fail(`must have at least ${s.minItems} items`);
      if (typeof s.maxItems === "number" && v.length > s.maxItems)
        fail(`must have at most ${s.maxItems} items`);
      if (s.uniqueItems === true) {
        for (let i = 0; i < v.length; i++) {
          for (let j = i + 1; j < v.length; j++)
            if (equal(v[i], v[j])) fail(`items ${i} and ${j} are equal`);
        }
      }
      const prefix = Array.isArray(s.prefixItems) ? (s.prefixItems as Schema[]) : [];
      v.forEach((item, i) => {
        const sub = i < prefix.length ? prefix[i] : s.items;
        if (sub !== undefined) this.#check(sub as Schema, item, base, `${path}/${i}`, out);
      });
      if (s.contains !== undefined) {
        const n = v.filter((item) => this.#ok(s.contains as Schema, item, base)).length;
        const min = typeof s.minContains === "number" ? s.minContains : 1;
        if (n < min) fail(`must contain at least ${min} matching items`);
        if (typeof s.maxContains === "number" && n > s.maxContains)
          fail(`must contain at most ${s.maxContains} matching items`);
      }
    }
    if (Array.isArray(s.allOf))
      for (const sub of s.allOf as Schema[]) this.#check(sub, v, base, path, out);
    if (Array.isArray(s.anyOf) && !(s.anyOf as Schema[]).some((sub) => this.#ok(sub, v, base)))
      fail("must match one of anyOf");
    if (Array.isArray(s.oneOf)) {
      const n = (s.oneOf as Schema[]).filter((sub) => this.#ok(sub, v, base)).length;
      if (n !== 1) fail(`must match exactly one of oneOf, matched ${n}`);
    }
    if (s.not !== undefined && this.#ok(s.not as Schema, v, base)) fail("must not match not");
    if (s.if !== undefined) {
      const branch = this.#ok(s.if as Schema, v, base) ? s.then : s.else;
      if (branch !== undefined) this.#check(branch as Schema, v, base, path, out);
    }
  }
}

let shared: SchemaSet | undefined;

/** Issues of `value` against a Hail schema, such as `event`, `knock` or `content/hail.message`. */
export function checkSchema(name: string, value: unknown): SchemaIssue[] {
  shared ??= new SchemaSet();
  return shared.check(name, value);
}

/** One line summary of schema issues. */
export function describeIssues(issues: SchemaIssue[]): string {
  return issues
    .slice(0, 3)
    .map((i) => `${i.path || "/"} ${i.message}`)
    .join("; ");
}

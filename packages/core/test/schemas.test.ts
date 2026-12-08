import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import Ajv2020 from "ajv/dist/2020.js";
import { SCHEMA_BASE, SchemaSet } from "../src/index.ts";
import { SCHEMAS } from "../src/schemas.generated.ts";
import { readJson, SPEC, vector, walk } from "./spec.ts";

const set = new SchemaSet();
const ajv = new Ajv2020.default({
  strict: true,
  strictRequired: false,
  strictTypes: false,
  allErrors: true,
  allowUnionTypes: true,
});
for (const s of Object.values(SCHEMAS)) ajv.addSchema(s as object);

function agree(name: string, value: unknown): boolean {
  const id = name.includes("#") ? SCHEMA_BASE + name : `${SCHEMA_BASE}${name}.json`;
  const validate = ajv.getSchema(id);
  assert.ok(validate, `Ajv has ${id}`);
  const ajvVerdict = validate(value) as boolean;
  const ours = set.valid(name, value);
  assert.equal(ours, ajvVerdict, `${name}: ours ${ours}, Ajv ${ajvVerdict}`);
  return ours;
}

describe("generated schemas", () => {
  it("hold every schema file of the specification", () => {
    const files = walk(path.join(SPEC, "schemas/v1")).filter((f) => f.endsWith(".json"));
    assert.equal(Object.keys(SCHEMAS).length, files.length);
    for (const f of files) {
      const s = JSON.parse(fs.readFileSync(f, "utf8"));
      assert.deepEqual(SCHEMAS[s.$id], s, f);
    }
  });
});

describe("examples", () => {
  for (const kind of ["valid", "invalid"] as const) {
    const dir = path.join(SPEC, "examples", kind);
    for (const schema of fs.readdirSync(dir)) {
      for (const f of walk(path.join(dir, schema))) {
        it(`${kind}/${schema}/${path.basename(f)}`, () => {
          assert.equal(agree(schema, JSON.parse(fs.readFileSync(f, "utf8"))), kind === "valid");
        });
      }
    }
  }
});

describe("objects inside the vectors", () => {
  it("events, transactions, card and key document pass their schema", () => {
    for (const c of vector<{ cases: { finalEvent: unknown; proposedEvent: unknown }[] }>(
      "events.json",
    ).cases) {
      assert.ok(agree("event", c.finalEvent));
      assert.ok(agree("proposed-event", c.proposedEvent));
    }
    for (const c of vector<{ cases: { body: string }[] }>("request-signatures.json").cases) {
      if (c.body) assert.ok(agree("transaction", JSON.parse(c.body)));
    }
    assert.ok(
      agree("agent-card", vector<{ signedCard: unknown }>("card-signature.json").signedCard),
    );
    assert.ok(agree("keys", vector<{ document: unknown }>("server-keys.json").document));
  });
  it("identifiers agree with the patterns of common.json", () => {
    const ids = readJson<{ valid: Record<string, string[]>; invalid: Record<string, string[]> }>(
      "vectors",
      "identifiers.json",
    );
    for (const [expect, table] of [
      [true, ids.valid],
      [false, ids.invalid],
    ] as const) {
      for (const [kind, list] of Object.entries(table)) {
        for (const s of list)
          assert.equal(agree(`common.json#/$defs/${kind}`, s), expect, `${kind} ${s}`);
      }
    }
  });
});

describe("JSON blocks in the documents", () => {
  const docs = ["spec", "ko/spec", "hips", "ko/hips"].flatMap((d) =>
    walk(path.join(SPEC, d)).filter((f) => f.endsWith(".md")),
  );
  const re =
    /(?:<!--\s*schema:\s*([a-z0-9./-]+)(?:\s*;[^>]*)?\s*-->\s*\n)?```json\n([\s\S]*?)\n```/g;
  let typed = 0;
  for (const f of docs) {
    const text = fs.readFileSync(f, "utf8");
    for (const m of text.matchAll(re)) {
      if (!m[1]) continue;
      typed++;
      const name = m[1];
      const body = m[2] as string;
      it(`${path.relative(SPEC, f)} ${name}`, () => {
        assert.ok(agree(name, JSON.parse(body)));
      });
    }
  }
  it("found schema blocks", () => {
    assert.ok(typed > 20, `only ${typed} blocks`);
  });
});

describe("schema issues", () => {
  it("name the place and the rule", () => {
    const issues = set.check("knock", { from: "@krisamin:ara.ax" });
    assert.ok(issues.some((i) => i.message.includes("to is required")));
    assert.ok(issues.some((i) => i.path === "/from" && i.message.startsWith("must match")));
  });
});

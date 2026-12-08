// Helpers that read the specification submodule. Tests never copy values
// out of the vectors; they read them from spec/ every time.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SigningKey } from "../src/index.ts";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
export const SPEC = path.join(ROOT, "spec");

export function readJson<T = unknown>(...parts: string[]): T {
  return JSON.parse(fs.readFileSync(path.join(SPEC, ...parts), "utf8")) as T;
}

export function vector<T = Record<string, unknown>>(name: string): T {
  return readJson<T>("vectors", name);
}

export function walk(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .flatMap((d) => (d.isDirectory() ? walk(path.join(dir, d.name)) : [path.join(dir, d.name)]))
    .sort();
}

interface KeyEntry {
  server: string;
  keyId: string;
  label: string;
  seedHex: string;
  publicKey: string;
}

/** The test key named like "ara.ax ed25519:2026a" in the vectors. */
export function testKey(name: string): SigningKey {
  const [server, keyId] = name.split(" ") as [string, string];
  const entry = vector<{ keys: KeyEntry[] }>("keys.json").keys.find(
    (k) => k.server === server && k.keyId === keyId,
  );
  if (!entry) throw new Error(`no test key ${name}`);
  return SigningKey.fromLabel(server, keyId, entry.label);
}

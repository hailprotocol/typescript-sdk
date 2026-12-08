#!/usr/bin/env node
// Release helper for the four @hailprotocol packages.
//
//   node scripts/release.mjs version 0.2.1   set the version of every package
//   node scripts/release.mjs check v0.2.1    the tag names the version of every package
//   node scripts/release.mjs publish         publish what the registry does not have yet
//   node scripts/release.mjs publish --dry-run
//
// The release workflow (.github/workflows/release.yml) runs check and publish.
// Publishing authenticates with npm trusted publishing (OIDC), so no token is
// read here. A version that is already on the registry is skipped, so a
// failed run can be run again.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Dependency order: each package only depends on the ones before it.
export const ORDER = ["core", "signature", "client", "server"];
const REGISTRY = "https://registry.npmjs.org";
const NPM_MIN = [11, 5, 1];
const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

const root = new URL("..", import.meta.url).pathname;
const manifestPath = (dir) => join(root, "packages", dir, "package.json");
const manifest = (dir) => JSON.parse(readFileSync(manifestPath(dir), "utf8"));

function fail(message) {
  console.error(`release: ${message}`);
  process.exit(1);
}

function versions() {
  return ORDER.map((dir) => {
    const pkg = manifest(dir);
    return { dir, name: pkg.name, version: pkg.version };
  });
}

function setVersion(version) {
  if (!SEMVER.test(version ?? "")) fail(`not a version: ${version}`);
  for (const dir of ORDER) {
    const path = manifestPath(dir);
    const text = readFileSync(path, "utf8");
    const next = text.replace(/"version": "[^"]*"/, `"version": "${version}"`);
    if (next === text && manifest(dir).version !== version) fail(`no version field in ${path}`);
    writeFileSync(path, next);
  }
  console.log(`release: every package is at ${version}`);
}

function check(tag) {
  const match = /^v(.+)$/.exec(tag ?? "");
  if (!match || !SEMVER.test(match[1])) fail(`tag must look like v1.2.3, got ${tag}`);
  const wanted = match[1];
  const wrong = versions().filter((p) => p.version !== wanted);
  if (wrong.length > 0) {
    for (const p of wrong)
      console.error(`release: ${p.name} is at ${p.version}, tag ${tag} wants ${wanted}`);
    fail(`run \`node scripts/release.mjs version ${wanted}\` and commit before tagging`);
  }
  console.log(`release: tag ${tag} matches all ${ORDER.length} packages`);
}

function npmVersionOk() {
  const have = execFileSync("npm", ["--version"], { encoding: "utf8" }).trim();
  const parts = have.split(".").map((n) => Number.parseInt(n, 10));
  for (let i = 0; i < 3; i++) {
    if (parts[i] > NPM_MIN[i]) return have;
    if (parts[i] < NPM_MIN[i])
      fail(`npm ${have} is too old for trusted publishing, need ${NPM_MIN.join(".")} or later`);
  }
  return have;
}

async function onRegistry(name, version) {
  const response = await fetch(`${REGISTRY}/${name}/${version}`, {
    headers: { accept: "application/json" },
  });
  if (response.status === 200) return true;
  if (response.status === 404) return false;
  fail(`registry answered ${response.status} for ${name}@${version}`);
}

async function publish(dryRun) {
  const npm = npmVersionOk();
  console.log(`release: npm ${npm}${dryRun ? ", dry run" : ""}`);
  const out = mkdtempSync(join(tmpdir(), "hail-release-"));
  try {
    for (const { dir, name, version } of versions()) {
      if (await onRegistry(name, version)) {
        console.log(`release: ${name}@${version} is already on the registry, skipped`);
        continue;
      }
      // pnpm pack turns workspace:* into the exact version of the sibling.
      const dest = join(out, dir);
      execFileSync("pnpm", ["pack", "--pack-destination", dest], {
        cwd: join(root, "packages", dir),
        stdio: "inherit",
      });
      const tarballs = readdirSync(dest).filter((f) => f.endsWith(".tgz"));
      if (tarballs.length !== 1) fail(`expected one tarball for ${name}, found ${tarballs.length}`);
      const args = ["publish", join(dest, tarballs[0]), "--access", "public"];
      args.push(...(dryRun ? ["--dry-run"] : ["--provenance"]));
      console.log(`release: npm ${args.join(" ")}`);
      execFileSync("npm", args, { stdio: "inherit" });
    }
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}

const [command, arg] = process.argv.slice(2);
if (command === "version") setVersion(arg);
else if (command === "check") check(arg);
else if (command === "publish") await publish(arg === "--dry-run");
else fail("usage: release.mjs version <x.y.z> | check <vX.Y.Z> | publish [--dry-run]");

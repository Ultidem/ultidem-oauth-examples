import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { jobsFor, pickableJobs } from "./changed-examples.mjs";

const root = new URL("../", import.meta.url);
const workflow = readFileSync(new URL(".github/workflows/ci.yml", root), "utf8");
const all = pickableJobs(workflow);

test("every job but the two that always run is picked by its own name", () => {
  const jobs = [...workflow.slice(workflow.indexOf("\njobs:")).matchAll(/^  ([a-z0-9-]+):$/gm)].map((m) => m[1]);
  assert.deepEqual(jobs.filter((job) => job !== "changed" && job !== "shared-copies"), all);
});

test("every example directory has a job", async () => {
  const shared = new Set([".github", "conformance", "docs", "scripts", "m2m-client-credentials"]);
  const { stdout } = await promisify(execFile)("git", ["ls-files", "-z"], { cwd: fileURLToPath(root) });
  const files = stdout.split("\0");
  const directories = new Set(files.filter((file) => file.includes("/")).map((file) => file.split("/")[0]));
  for (const name of directories) if (!shared.has(name)) assert.ok(all.includes(name), `${name} has no CI job`);
});

test("an example's change needs that example", () => {
  assert.deepEqual(
    jobsFor(["python-flask/app.py", "go-stdlib/main.go"], all),
    all.filter((job) => job === "python-flask" || job === "go-stdlib"),
  );
  assert.deepEqual(jobsFor(["m2m-client-credentials/m2m.sh"], all), ["curl-walkthrough"]);
});

test("prose needs none, and nothing hides a change beside it", () => {
  assert.deepEqual(jobsFor(["README.md", "docs/CONCEPTS.md", "llms.txt"], all), []);
  assert.deepEqual(jobsFor(["README.md", "php-plain/README.md"], all), ["php-plain"]);
});

test("anything shared or unknown needs all of them", () => {
  for (const file of [
    "conformance/run.mjs",
    "conformance/package.json",
    "verifier-sidecar/package.json",
    "verifier-sidecar/server.js",
    ".github/workflows/ci.yml",
    ".github/actions/verifier-sidecar/action.yml",
    "scripts/build-one-signin-inline.sh",
    "package.json",
    "new-example/app.js",
  ]) {
    assert.deepEqual(jobsFor(["python-flask/app.py", file], all), all, file);
  }
});

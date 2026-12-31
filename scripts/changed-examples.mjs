/**
 * Which CI jobs a run has to do. Each example is self-contained, so a change to
 * one needs only that one's job; anything they share needs all of them.
 *
 * Compared with the last commit every needed job PASSED on, not with the
 * previous push: a run that failed, or that a newer push replaced, leaves its
 * changes to the next one. Run everything if there is no baseline
 * or the comparison fails.
 */
import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** Directories that are not their job's name. */
const JOB_OF_DIRECTORY = { "m2m-client-credentials": "curl-walkthrough" };

/** Every job that is picked from, read from the workflow itself. */
export const pickableJobs = (workflow) =>
  [...workflow.matchAll(/contains\(fromJSON\(needs\.changed\.outputs\.jobs\), '([a-z0-9-]+)'\)/g)].map((m) => m[1]);

/** The jobs these changed files need. A path nothing here knows needs them all. */
export const jobsFor = (files, all) => {
  const picked = new Set();
  for (const file of files) {
    const [directory, ...rest] = file.split("/");
    // Prose and repo housekeeping: no job reads them.
    if (rest.length === 0 && /\.(md|txt)$|^LICENSE$|^\.gitignore$/.test(file)) continue;
    if (directory === "docs") continue;
    const job = JOB_OF_DIRECTORY[directory] ?? directory;
    // The sidecar is part of every example's test, and so is the suite.
    if (rest.length === 0 || directory === "verifier-sidecar" || !all.includes(job)) return [...all];
    picked.add(job);
  }
  return all.filter((job) => picked.has(job));
};

const run = (command, args) =>
  execFileSync(command, args, { encoding: "utf8" }).trim();
const api = (path) => JSON.parse(run("gh", ["api", path]));

const decide = (all) => {
  const { GITHUB_EVENT_NAME: event, GITHUB_BASE_REF: base, GITHUB_REPOSITORY: repo } = process.env;
  if (event === "pull_request") {
    return jobsFor(run("git", ["diff", "--name-only", `origin/${base}...HEAD`]).split("\n").filter(Boolean), all);
  }
  if (event !== "push") return all;
  const last = api(`repos/${repo}/actions/workflows/ci.yml/runs?branch=staging&event=push&status=success&per_page=1`).workflow_runs[0];
  if (!last) return all;
  // Rewritten history: the commit is not behind this one, so git refuses here.
  run("git", ["merge-base", "--is-ancestor", last.head_sha, "HEAD"]);
  return jobsFor(run("git", ["diff", "--name-only", last.head_sha, "HEAD"]).split("\n").filter(Boolean), all);
};

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const all = pickableJobs(readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8"));
  let jobs = all;
  try {
    jobs = decide(all);
  } catch (error) {
    console.log(`Running everything: ${error.message}`);
  }
  console.log(`Jobs: ${jobs.join(", ") || "none"}`);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `jobs=${JSON.stringify(jobs)}\n`);
}

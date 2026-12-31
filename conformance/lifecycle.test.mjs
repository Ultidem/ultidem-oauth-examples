import { spawn } from "node:child_process";
import assert from "node:assert/strict";
import { EventEmitter, once } from "node:events";
import test from "node:test";
import { groupAlive, stopGroup, waitForHttp } from "./lifecycle.mjs";

test("probe the group, treating only ESRCH as absent on signal errors", t => {
  const kill = t.mock.method(process, "kill", (pid, signal) => {
    assert.equal(pid, -12345);
    assert.equal(signal, 0);
    throw Object.assign(new Error(), { code: "EPERM" });
  });
  assert.equal(groupAlive(12345), true);
  kill.mock.mockImplementation(() => { throw Object.assign(new Error(), { code: "ESRCH" }); });
  assert.equal(groupAlive(12345), false);
  kill.mock.mockImplementation(() => { throw new Error("unexpected"); });
  assert.throws(() => groupAlive(12345), /unexpected/);
});

test("readiness reports wrapper exit and output, including signal deaths", async () => {
  const child = Object.assign(new EventEmitter(), {
    exitCode: 1, signalCode: null, spawnfile: "wrapper", output: "bind EADDRINUSE",
  });
  const ready = options => waitForHttp("http://localhost:4002", 1000, child, options);
  await assert.rejects(ready(), /wrapper exited \(1\).*\nbind EADDRINUSE/);
  assert.equal(await ready({ expectExit: true }), false);
  child.exitCode = null;
  child.signalCode = "SIGTERM";
  await assert.rejects(ready({ expectExit: true }), /SIGTERM.*\nbind EADDRINUSE/);
});

test("stop a live group after its wrapper exits without using sockets", async () => {
  // The descendant ignores TERM before announcing readiness.
  const wrapper = spawn("sh", ["-c", `
    (trap '' TERM; echo ready; exec tail -f /dev/null) &
  `], { detached: true });
  try {
    const signal = AbortSignal.timeout(5000);
    const [[code], [data]] = await Promise.all([
      once(wrapper, "exit", { signal }),
      once(wrapper.stdout, "data", { signal }),
    ]);
    assert.equal(code, 0);
    assert.match(data.toString(), /ready/);
    assert.equal(groupAlive(wrapper.pid), true);
    await stopGroup(wrapper.pid, 0);
    assert.equal(groupAlive(wrapper.pid), false);
  } finally {
    if (groupAlive(wrapper.pid)) await stopGroup(wrapper.pid, 0);
  }
});

import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import test from "node:test";
import { groupAlive, startServer, stopApp, waitForHttp } from "./lifecycle.mjs";

async function listen(server, host, port = 0) {
  server.listen(port, host);
  await once(server, "listening");
  return server.address().port;
}

async function close(server) {
  server.close();
  await once(server, "close");
}

const start = (port, script) => startServer(process.execPath, ["-e", script], {
  env: { ...process.env, PORT: String(port) },
});

const serverScript = `
  process.on("SIGTERM", () => {});
  require("node:http").createServer((req, res) => res.end("ours"))
    .listen(Number(process.env.PORT), "127.0.0.1");
`;
const wrapper = `
  require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(serverScript)}], { stdio: "inherit" });
  process.on("SIGUSR2", () => process.exit(0));
`;

for (const exitFirst of [false, true]) {
  test(`stop a stubborn server when wrapper exits ${exitFirst ? "before" : "during"} shutdown`, async () => {
    const reserve = createServer();
    const port = await listen(reserve, "127.0.0.1");
    await close(reserve);
    const child = await start(port, wrapper);
    try {
      const answer = await waitForHttp("http://127.0.0.1:" + port, 10_000, child);
      assert.equal(answer.text, "ours");
      if (exitFirst) {
        child.kill("SIGUSR2");
        await once(child, "exit", { signal: AbortSignal.timeout(5000) });
        assert.equal(groupAlive(child.pid), true);
      }
    } finally {
      await stopApp(child, { graceMs: 200 });
    }
    assert.equal(groupAlive(child.pid), false);
    await listen(reserve, "127.0.0.1", port);
    await close(reserve);
  });
}

for (const host of ["127.0.0.1", "::1"]) {
  test("reject occupied port on " + host, async t => {
    const other = createServer();
    try {
      const port = await listen(other, host);
      await assert.rejects(start(port, ""), /already listening/);
    } catch (error) {
      if (host === "::1" && ["EAFNOSUPPORT", "EADDRNOTAVAIL"].includes(error.code)) return t.skip(error.message);
      throw error;
    } finally { if (other.listening) await close(other); }
  });
}

test("a wrapper can serve elsewhere, but shutdown requires the port to be free", async () => {
  const other = createServer((req, res) => res.end("ready"));
  const port = await listen(other, "127.0.0.1");
  await close(other);
  const child = await start(port, 'new MessageChannel().port1.on("message", () => {})');
  try {
    await listen(other, "127.0.0.1", port);
    const answer = await waitForHttp("http://127.0.0.1:" + port, 5000, child);
    assert.equal(answer.text, "ready");
    await assert.rejects(stopApp(child, { timeoutMs: 500 }), /still accepts connections/);
  } finally {
    if (other.listening) await close(other);
    if (groupAlive(child.pid)) await stopApp(child);
  }
});

test("a child exiting during the HTTP response fails readiness", async () => {
  const server = createServer((req, res) => {
    res.write("partial");
    child.once("exit", () => res.end("done"));
    child.kill();
  });
  const port = await listen(server, "127.0.0.1");
  await close(server);
  const child = await start(port, "setInterval(() => {}, 1000)");
  try {
    await listen(server, "127.0.0.1", port);
    await assert.rejects(waitForHttp("http://127.0.0.1:" + port, 5000, child), /exited \(SIGTERM\)/);
  } finally {
    await close(server);
    await stopApp(child);
  }
});

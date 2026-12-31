import { spawn } from "node:child_process";
import { once } from "node:events";
import { get } from "node:http";
import { connect } from "node:net";
import { setTimeout as delay } from "node:timers/promises";

const groups = new Set();

// Keep detached groups registered even if their wrapper exits first.
export function installCleanup() {
  process.on("exit", () => {
    for (const pid of groups) {
      try { process.kill(-pid, "SIGKILL"); } catch { /* best effort on abrupt exit */ }
    }
  });
  for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => process.exit(130));
}

export async function until(predicate, timeoutMs) {
  const deadline = performance.now() + timeoutMs;
  do {
    if (await predicate()) return true;
    const left = deadline - performance.now();
    if (left <= 0) return false;
    await delay(Math.min(100, left));
  } while (true);
}

async function listening(port) {
  for (const host of ["127.0.0.1", "::1"]) {
    const socket = connect({ host, port, signal: AbortSignal.timeout(1000) });
    try {
      await once(socket, "connect");
      return host;
    } catch (error) {
      if (error.code === "ECONNREFUSED") continue;
      if (host === "::1" && ["EAFNOSUPPORT", "EADDRNOTAVAIL", "ENETUNREACH"].includes(error.code)) continue;
      throw new Error(`Cannot check ${host} port ${port}: ${error.message}`, { cause: error });
    } finally { socket.destroy(); }
  }
}

export async function startServer(cmd, args, { env, verbose, ...options }) {
  const port = Number(env.PORT);
  const host = await listening(port);
  if (host) throw new Error(`Cannot start ${cmd}: already listening on ${host} port ${port}`);
  const child = spawn(cmd, args, { ...options, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  child.port = port;
  child.output = "";
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", chunk => {
      child.output = (child.output + chunk).slice(-20_000);
      if (verbose) process.stderr.write(chunk);
    });
  }
  await once(child, "spawn");
  groups.add(child.pid);
  return child;
}

export function groupAlive(pid) {
  try {
    process.kill(-pid, 0);
    return true;
  } catch (error) {
    if (error.code === "ESRCH") return false;
    if (error.code === "EPERM") return true;
    throw error;
  }
}

function signalGroup(pid, signal) {
  try { process.kill(-pid, signal); }
  catch (error) {
    if (error.code !== "ESRCH") throw new Error(`Cannot send ${signal} to group ${pid}: ${error.message}`, { cause: error });
  }
}

export async function stopGroup(pid, graceMs = 15_000, timeoutMs = 5000) {
  const gone = () => !groupAlive(pid);
  signalGroup(pid, "SIGTERM");
  if (!(await until(gone, graceMs))) {
    signalGroup(pid, "SIGKILL");
    if (!(await until(gone, timeoutMs))) {
      throw new Error(`Process group ${pid} still alive after SIGKILL`);
    }
  }
  groups.delete(pid);
}

export async function stopApp(child, { graceMs, timeoutMs = 5000 } = {}) {
  if (!child) return;
  const { pid, port } = child;
  await stopGroup(pid, graceMs, timeoutMs);
  if (!(await until(async () => !(await listening(port)), timeoutMs))) {
    throw new Error(`Port ${port} still accepts connections after stopping process group ${pid}:\n${child.output}`);
  }
}

async function probe(url, signal) {
  try {
    const req = get(url, { agent: false, signal });
    const [response] = await once(req, "response");
    let text = "";
    for await (const chunk of response) text += chunk;
    return { status: response.statusCode, text };
  } catch (error) {
    if (!signal.aborted && !["ECONNREFUSED", "ECONNRESET", "EPIPE"].includes(error.code)) throw error;
  }
}

export async function waitForHttp(url, timeoutMs, child, { expectExit = false, anyStatus = false } = {}) {
  const exit = new AbortController();
  const abort = () => exit.abort();
  child.once("exit", abort);
  const exited = () => child.exitCode !== null || child.signalCode !== null;
  const deadline = performance.now() + timeoutMs;
  let answer;
  try {
    await until(async () => {
      if (exited()) return true;
      const timeout = AbortSignal.timeout(Math.max(1, Math.min(5000, Math.ceil(deadline - performance.now()))));
      answer = await probe(url, AbortSignal.any([exit.signal, timeout]));
      return exited() || (answer && (anyStatus || answer.status < 500));
    }, timeoutMs);
    if (exited()) {
      if (expectExit && child.exitCode !== null) return false;
      throw new Error(`${child.spawnfile} exited (${child.signalCode ?? child.exitCode}) before serving ${url}:\n${child.output}`);
    }
    if (answer && (anyStatus || answer.status < 500)) return answer;
    throw new Error(`No acceptable HTTP response from ${url} within ${timeoutMs}ms:\n${child.output}`);
  } finally { child.off("exit", abort); }
}

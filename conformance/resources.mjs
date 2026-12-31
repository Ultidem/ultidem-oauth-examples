// One external contract for the three APIs. No live issuer or user data.
import { checkPrivateFiles } from "./private-files.mjs";
import assert from "node:assert/strict";
import { installCleanup, startServer, stopApp, waitForHttp } from "./lifecycle.mjs";
import { once } from "node:events";
import { createServer } from "node:http";
import { generateJwsKeyPair, jwsPublicJwk, signJws } from "@ultidem/sdk/suite";

installCleanup();
const key = generateJwsKeyPair();
const audience = "cli_example";
const encode = obj => Buffer.from(JSON.stringify(obj)).toString("base64url");
let reads = 0;
let unavailable = false;
const provider = createServer((req, res) => {
  res.setHeader("Content-Type", "application/json");
  if (req.url === "/jwks") {
    reads++;
    if (unavailable) return res.writeHead(503).end();
    res.end(JSON.stringify({ keys: [jwsPublicJwk(key.publicKey)] }));
  } else res.end(JSON.stringify({ issuer, jwks_uri: issuer + "/jwks" }));
});
provider.listen(0, "127.0.0.1");
await once(provider, "listening");
const issuer = "http://127.0.0.1:" + provider.address().port;

function token(typ, aud, kid = key.kid, claims = {}) {
  const iat = Math.floor(Date.now() / 1000);
  const input = encode({ alg: "ML-DSA-87", typ, kid }) + "." +
    encode({ iss: issuer, aud, sub: "subject", email: "private@example.com", iat, exp: iat + 300, ...claims });
  return input + "." + signJws(key.secretKey, input);
}

async function checkServer(name, port, source, cmd, ...args) {
  const url = "http://127.0.0.1:" + port;
  const start = expected => startServer(cmd, args, {
    cwd: new URL("../resource-server/" + name + "/", import.meta.url),
    env: { ...process.env, ULTIDEM_ISSUER_URI: issuer, PORT: String(port), DEBUG_CLAIMS: "", ULTIDEM_AUDIENCE: expected },
  });
  const missing = await start(undefined);
  let output = "";
  missing.stderr.on("data", data => { output += data; });
  try {
    const [code] = await once(missing, "exit", { signal: AbortSignal.timeout(10000) });
    assert.ok(code && output.includes("ULTIDEM_AUDIENCE"), name + " missing audience");
  } finally { await stopApp(missing); }

  const child = await start(audience);
  let logs = "";
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", chunk => { logs += chunk; });
  }
  try {
    await waitForHttp(url, 10_000, child, { anyStatus: true });
    await checkPrivateFiles(url, source);
    async function check(jwt, status) {
      const res = await fetch(url + "/api/me", { headers: { Authorization: "Bearer " + jwt } });
      assert.equal(res.status, status, name + " bearer response");
    }
    const valid = token("at+jwt", audience);
    if (unavailable) {
      await check(valid, 503);
      await check(valid, 503);
      return;
    }
    await check(valid, 200);
    await check(token("at+jwt", audience, key.kid, { exp: 1 }), 401);
    await check(token("at+jwt", audience, key.kid, { iss: issuer + "/other" }), 401);
    await check(token(undefined, audience), 401);
    await check(token("JWT", audience), 401);
    await check(token("at+jwt", "cli_other"), 401);
    await check(valid.slice(0, -8) + "AAAAAAAA", 401);
    const before = reads;
    for (let i = 0; i < 5; i++) await check(token("at+jwt", audience, generateJwsKeyPair().kid), 401);
    assert.ok(reads - before <= 1, name + " repeated JWKS refresh");
    await check(valid, 200);
    assert.ok(!logs.includes("private@example.com"), name + " logged claims");
  } finally {
    await stopApp(child);
  }
}

try {
  for (const server of [
    ["node", 4014, "/server.js", "node", "server.js"],
    ["python", 4015, "/app.py", "python", "app.py"],
    ["go", 4016, "/main.go", "./api"],
  ]) {
    try {
      unavailable = false;
      await checkServer(...server);
      unavailable = true;
      await checkServer(...server);
      console.log(server[0] + " passed");
    } catch (error) {
      console.error(server[0] + " failed", error);
      process.exitCode = 1;
    }
  }
} finally { provider.close(); }

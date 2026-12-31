import assert from "node:assert/strict";
import { Readable } from "node:stream";
import test from "node:test";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PRESENTATION_VERSION, computeFactId, monthNumber } from "@ultidem/sdk/credentials";
import { beginIssuance, buildPresentation, completeIssuance, establishPredicates, generateNymSecret } from "@ultidem/sdk/credentials/protocol";
import { createTestClientBindingIssuer, createTestIssuer } from "@ultidem/sdk/credentials/issuer-testkit";
import { factSnapshotFrom, PresentationRequestStore } from "../node-express/ultidem-verify.js";
import { agePresentation, ageResult, ageToken } from "../node-express/age-check.js";
import { usPassport } from "./document-evidence.mjs";
import { directAge } from "../node-express/age-direct.js";

test("only a complete matching ID token group can grant age, for at most ten minutes", t => {
  const now = 1800000000;
  t.mock.timers.enable({ apis: ["Date"], now: now * 1000 });
  const session = {};
  const group = (level, value) => ({ verification: { assurance_level: level }, claims: { age_over_18: value } });
  const check = (groups, allow = false, sub = "one", exp = now + 800) =>
    ageToken(session, "one", { sub, exp, verified_claims: groups }, allow);
  assert.equal(check([group("high", false), group("low", true)]).reason, "NOT_PROVEN");
  assert.equal(check(group("high", 1)).proof, null);
  assert.equal(check([], true).reason, "NOT_PROVEN_OPTIONAL");
  assert.equal(check(group("high", true), false, "other").reason, "SUBJECT_NOT_SIGNED_IN_USER");
  assert.equal(check(group("low", true), true).proof.exp, now + 600);
  const proof = check([group("high", true), group("low", true)], true, "one", now + 5).proof;
  assert.equal(proof.level, "high");
  assert.equal(check(group("low", true), true).proof, proof);
  t.mock.timers.tick(5000);
  assert.equal(ageResult(session).proof, null);
});

test("the sidecar and the in-process verifier agree on each proof of age", async () => {
  const now = Math.floor(Date.now() / 1000);
  const origin = "http://localhost:4003";
  const definitions = {};
  const catalogue = [];
  const ids = {};
  for (const name of ["age", "age_low", "age_estimate"]) {
    const estimate = name === "age_estimate";
    const definition = {
      v: 1, name, shape: "f16", expGrid: "year-end-plus-5", validityDays: estimate ? 90 : 1825,
      consent: { label: "Age", description: "That you are older than a threshold." },
      values: ["over_13", "over_16", "over_18", "over_21"].map(name =>
        ({ name, encoding: "u64", disclosure: "request", kind: "predicate" })).concat({
          name: estimate ? "estimator" : "assurance", encoding: estimate ? "utf8" : "u64",
          disclosure: "always", kind: "value",
        }),
    };
    ids[name] = await computeFactId(definition);
    definitions[ids[name]] = definition;
    catalogue.push({ factId: ids[name], definition });
  }
  const facts = await factSnapshotFrom(catalogue);
  const { resolver } = facts;
  const s = generateNymSecret();
  const keys = [];
  async function issue(issuer, fact, established) {
    const authority = await createTestIssuer({
      issuer, kid: "test" + keys.length, facts: [fact], definitions, resolver,
      seed: new Uint8Array(32).fill(keys.length + 1), notBefore: now - 60, notAfter: now + 86400,
    });
    keys.push(authority.record);
    const pending = await beginIssuance({ s, fact });
    const response = await authority.issue({ request: pending.request, established, iat: now });
    const done = await completeIssuance({ s, pending, response, resolver, issuerPublicKey: authority.keyPair.publicKey });
    assert.ok(done.ok, done.reason);
    return done.credential;
  }
  const identity = await issue("ultidem-identity", "identity:core", { sidc: "test-sidc", assurance: 1 });
  const credentials = [];
  for (const [name, v5] of [["age", 3], ["age_estimate", "test@1"], ["age", usPassport]]) {
    credentials.push(await issue(name === "age" ? "ultidem-document" : "ultidem-age", ids[name], {
      ...establishPredicates(definitions[ids[name]], ["over_18"]), verified_at: monthNumber(now), v5,
    }));
  }
  const dir = await mkdtemp(join(tmpdir(), "ultidem-verifier-"));
  const files = { ULTIDEM_FACTS_FILE: join(dir, "facts.json"), ULTIDEM_ISSUER_KEYS_FILE: join(dir, "keys.json") };
  await writeFile(files.ULTIDEM_FACTS_FILE, JSON.stringify({ facts: catalogue }));
  await writeFile(files.ULTIDEM_ISSUER_KEYS_FILE, JSON.stringify({
    v: PRESENTATION_VERSION, ciphersuite: "BLS12-381-SHA-256", signerNymEntropy: "1", pseudonymDst: "ULTIDEM-NYM-V1", keys,
  }));
  const old = process.env;
  process.env = { ...old, ...files };
  const { handle } = await import("../verifier-sidecar/server.js").finally(() => { process.env = old; });
  async function post(url, body) {
    const req = Object.assign(Readable.from([Buffer.from(JSON.stringify(body))]), {
      url, method: "POST", headers: { "content-type": "application/json" },
    });
    let result;
    await handle(req, { writeHead() {}, end(text) { result = JSON.parse(text); } });
    return result;
  }
  const idp = await createTestClientBindingIssuer("https://oauth.ultidem.com");
  const client = await idp.client({ clientId: "cli_example", origins: [origin] });
  const requests = new PresentationRequestStore({ bindings: { client: () => client } });
  const services = { appOrigin: origin, requests, issuerKeys: { keys: () => keys }, factCatalog: { snapshot: () => facts } };
  const session = {};
  const entry = { fact: "age", disclose: ["over_18"] };
  assert.equal((await post("/entries", { entries: [{ ...entry, allowLowAge: "true" }] })).reason, "INVALID_REQUEST");
  for (const [index, allowLowAge, level] of [[0, false, null], [1, true, "low"], [2, false, "substantial"], [1, true, "substantial"]]) {
    const entries = await post("/entries", { entries: [{ ...entry, allowLowAge }] });
    assert.deepEqual(entries.credentials, [{ disclose: ["v3"], facts: allowLowAge ? Object.values(ids) : [ids.age] }]);
    const { request } = await directAge("/age/request", { allowLowAge }, session, null, services);
    assert.deepEqual(request.credentials, entries.credentials);
    const answer = await buildPresentation({ origin, request, credentials: [identity, credentials[index]], clientBindingVerified: true, now, resolver, s });
    assert.ok(answer.ok, answer.reason);
    const { presentation } = answer;
    const verified = await post("/verify", { origin, request, presentation });
    assert.ok(verified.ok, verified.reason);
    const [proof] = verified.credentials;
    assert.equal(proof.name, index === 1 ? "age_estimate" : "age");
    assert.equal(proof.assuranceLevel, index === 2 ? "substantial" : "low");
    assert.equal(proof.disclosed.over_18, 1);
    assert.ok(proof.exp > now);
    const submit = () => directAge("/age/verify", { nonce: request.nonce, presentation, allowLowAge: !allowLowAge }, session, verified.sub, services);
    assert.equal((await submit()).proof?.level ?? null, level);
    assert.equal((await submit()).reason, "NONCE_UNKNOWN_OR_REPLAYED");
  }
});

test("a short-lived direct proof expires even after a weaker attempt", t => {
  const now = 1800000000;
  t.mock.timers.enable({ apis: ["Date"], now: now * 1000 });
  const session = {};
  const request = { credentials: [{ facts: ["age", "age_low", "age_estimate"] }] };
  const facts = { definition: name => ({ name }) };
  const submit = (assuranceLevel, exp) => agePresentation(session, "one", request, facts, {
    ok: true, sub: "one", credentials: [{ fact: "age", name: "age", disclosed: { over_18: 1 }, assuranceLevel, exp }],
  });
  const proof = submit("substantial", now + 2).proof;
  assert.equal(proof.exp, now + 2);
  assert.equal(submit("low", now + 500).proof, proof);
  t.mock.timers.tick(2000);
  assert.equal(ageResult(session).proof, null);
  assert.equal(submit("high", now + 1).reason, "NOT_PROVEN_OPTIONAL");
});

import assert from "node:assert/strict";
import test from "node:test";
import { acceptsDirectProof, checkEvidence, retryHint, hasStrongAssurance, oidcMinimum, oidcProof, recordChecks, requestEntry } from "../node-express/account-checks.js";

for (const oidc of [false, true]) {
  test(`${oidc ? "OIDC" : "direct"} not_proven neither removes nor renews an earlier proof`, t => {
    const start = 1_800_000_000;
    t.mock.timers.enable({ apis: ["Date"], now: start * 1000 });
    const account = { checks: {} };
    const submit = (status, disclosed, expiry) => recordChecks(account, [
      { id: "age18", status, level: "substantial", disclosed, exp: oidc ? null : expiry },
    ], oidc ? expiry : undefined);

    submit("verified", { over_18: 1 }, start + 120);
    t.mock.timers.tick(60_000);
    assert.deepEqual(submit("not_proven", oidc ? null : { over_18: 1 }, start + 900), {});
    assert.deepEqual(account.checks.age18, {
      level: "substantial", disclosed: { over_18: 1 }, verifiedAt: start * 1000, exp: start + 120,
    });
  });
}

const age = { group: "age", fact: "age", threshold: 18, disclose: ["over_18"] };
const name = { group: "document", fact: "document_identity", disclose: ["given_name", "family_name"] };
const facts = {
  entry: fact => ({ facts: [fact + "-id"], disclose: ["v3"] }),
  definition: id => ({ name: id.slice(0, -3) }),
};

test("a missing or incompatible estimate never widens an age request", () => {
  for (const estimate of [null, { facts: ["wrong-id"], disclose: ["v2"] }]) {
    const incomplete = { entry: fact => fact === "age_estimate" ? estimate : facts.entry(fact) };
    assert.equal(requestEntry(incomplete, age, true), null);
    assert.deepEqual(requestEntry(incomplete, age, false), facts.entry("age"));
  }
});

test("only the stored age entry can admit low evidence", () => {
  const strict = requestEntry(facts, age, false);
  const optional = requestEntry(facts, age, true);
  assert.deepEqual(optional.facts, ["age-id", "age_low-id", "age_estimate-id"]);
  const proof = { disclosed: { over_18: 1 }, assuranceLevel: "low", allowLowAge: true };
  for (const fact of optional.facts) {
    assert.equal(acceptsDirectProof(age, strict, facts, { ...proof, fact }), false);
    assert.equal(acceptsDirectProof(age, optional, facts, { ...proof, fact }), true);
  }
  for (const change of [{ assuranceLevel: "none" }, { disclosed: { over_18: 0 } }]) {
    assert.equal(acceptsDirectProof(age, optional, facts, { ...proof, fact: "age-id", ...change }), false);
  }
  assert.equal(checkEvidence("age", "low", "age_estimate"), ", from an age estimate");
});

test("document alternatives must disclose exactly the same slots", () => {
  const strict = requestEntry(facts, name);
  const optional = requestEntry(facts, name, true);
  assert.deepEqual(strict.facts, ["document_identity-id"]);
  assert.deepEqual(optional.facts, ["document_identity-id", "document_identity_low-id"]);
  for (const alternative of [null, { disclose: ["v1", "v3"] }, { disclose: ["v3", "v2"] }]) {
    const incompatible = { entry: id => id === name.fact ? facts.entry(id) : alternative };
    assert.equal(requestEntry(incompatible, name, true), null);
  }
  const proof = { fact: optional.facts[1], assuranceLevel: "low", disclosed: { given_name: "A", family_name: "B" } };
  assert.equal(acceptsDirectProof(name, strict, facts, proof), false);
  assert.equal(acceptsDirectProof(name, optional, facts, proof), true);
  assert.equal(acceptsDirectProof(name, optional, facts, { ...proof, disclosed: { given_name: "A" } }), false);
  assert.equal(checkEvidence("document", "low"), ", from a physical licence");
  assert.equal(checkEvidence("document", "substantial"), ", from a passport or wallet licence");
  assert.equal(retryHint("document", "low"), "");
  assert.equal(retryHint("document", "substantial"), "If you have an age estimate or a scanned driving licence, turn on “Also accept weaker checks” and try again.");
  assert.equal(retryHint("citizenship", "substantial"), "Citizenship needs a passport scanned in the One app and matched to your face.");
});

test("citizenship always requires a strong, positive proof for the requested country", () => {
  const citizen = { group: "citizenship", fact: "citizen_us", disclose: ["citizen"] };
  for (const allowWeak of [true, false]) {
    const entry = requestEntry(facts, citizen, allowWeak);
    assert.deepEqual(entry.facts, ["citizen_us-id"]);
    const proof = { fact: "citizen_us-id", assuranceLevel: "substantial", disclosed: { citizen: 1 } };
    assert.equal(acceptsDirectProof(citizen, entry, facts, proof), true);
    for (const change of [{ fact: "citizen_gb-id" }, { assuranceLevel: "low" }, { disclosed: { citizen: 0 } }]) {
      assert.equal(acceptsDirectProof(citizen, entry, facts, { ...proof, ...change }), false);
    }
  }
});

test("OIDC checks each group against independent age, citizenship and name minimums", () => {
  const citizen = { group: "citizenship", country: "US" };
  const low = { verification: { assurance_level: "low" },
    claims: { age_over_18: true, given_name: "A", family_name: "B", nationalities: ["USA"] } };
  const strong = { verification: { assurance_level: "high" },
    claims: { given_name: "Ada", family_name: "Lovelace" } };
  for (const allowWeak of [true, false]) {
    const answer = (check, claims = low) => oidcProof(check, claims, oidcMinimum(check.group, allowWeak));
    assert.equal(Boolean(answer(age)), allowWeak);
    assert.equal(answer(citizen), null);
    assert.equal(Boolean(answer(name)), allowWeak);
    assert.equal(answer(name, [strong, low]).disclosed.given_name, "Ada");
    assert.equal(answer(age, { claims: low.claims }), null);
  }
});

for (const oidc of [false, true]) {
  test(`${oidc ? "OIDC" : "direct"} retains valid stronger evidence and gates on its level`, t => {
    const start = 1_800_000_000;
    t.mock.timers.enable({ apis: ["Date"], now: start * 1000 });
    const account = { checks: {} };
    const save = (level, exp) => recordChecks(account, [
      { id: "age18", status: "verified", level, disclosed: { over_18: 1 }, exp: oidc ? null : exp },
    ], oidc ? exp : undefined);
    save("substantial", start + 60);
    const prior = account.checks.age18;
    assert.deepEqual(save("low", start + 900), {});
    assert.equal(account.checks.age18, prior);
    assert.equal(hasStrongAssurance(prior), true);
    t.mock.timers.tick(60_000);
    save("low", start + 900);
    assert.equal(account.checks.age18.level, "low");
    assert.equal(hasStrongAssurance(account.checks.age18), false);
    assert.equal(account.checks.age18.exp, start + 660);
  });
}

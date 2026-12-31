import assert from "node:assert/strict";
import test from "node:test";
import { completenessErrors } from "./completeness.mjs";

const expected = ["oidc.sign-in", "oidc.userinfo-subject"];
const signIn = { test: expected[0], ok: true };
const userInfo = { test: expected[1], ok: true };

test("each check counts once regardless of order or verdict", () => {
  assert.deepEqual(completenessErrors(expected, [{ ...userInfo, ok: false }, signIn]), []);
});

test("an aborted run reports every missing check", () => {
  assert.deepEqual(completenessErrors(expected, []), ["missing: oidc.sign-in", "missing: oidc.userinfo-subject"]);
});

test("a duplicate cannot replace a missing check even with the right total", () => {
  assert.deepEqual(completenessErrors(expected, [signIn, signIn]), [
    "duplicated: oidc.sign-in (2 times)", "missing: oidc.userinfo-subject",
  ]);
});

test("an extra check fails even if all required checks ran", () => {
  assert.deepEqual(completenessErrors(expected, [signIn, userInfo, { test: "extra", ok: true }]), ["unexpected: extra"]);
});

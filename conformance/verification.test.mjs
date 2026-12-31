import assert from "node:assert/strict";
import test from "node:test";
import { generateJwsKeyPair, jwsPublicJwk, signJws } from "@ultidem/sdk/suite";
import { IdTokenVerifier } from "../node-express/ultidem-verify.js";

const issuer = "https://issuer.example";
const key = generateJwsKeyPair();
const verifier = new IdTokenVerifier({
  issuer, jwksUri: issuer + "/jwks",
  fetchImpl: async () => Response.json({ keys: [jwsPublicJwk(key.publicKey)] }),
});
const now = Math.floor(Date.now() / 1000);
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
const input = encode({ alg: "ML-DSA-87", typ: "JWT", kid: key.kid }) + "." +
  encode({ iss: issuer, aud: "client", sub: "subject", nonce: "expected", iat: now, exp: now + 60 });
const token = input + "." + signJws(key.secretKey, input);

test("requires the relying party's audience", async () => {
  assert.equal((await verifier.verify(token, { nonce: "expected" })).ok, false);
});
test("requires the login nonce", async () => {
  assert.equal((await verifier.verify(token, { audience: "client" })).ok, false);
});
test("accepts both expected values", async () => {
  assert.equal((await verifier.verify(token, { audience: "client", nonce: "expected" })).ok, true);
});

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { runInNewContext } from "node:vm";

const source = (await readFile(new URL("../node-express/public/age.js", import.meta.url), "utf8")) + "\n" + await readFile(new URL("../node-express/public/verify.js", import.meta.url), "utf8");

// Click the real button handler with a local extension bridge and HTTP responses.
async function verify({ hostname = "localhost", timeout, extensionError, requestError, verdict, unavailable = [], allowLowAge = false, posts = [] }) {
  let click, result;
  const element = () => ({
    children: [],
    append(...nodes) { this.children.push(...nodes); },
    appendChild(node) { this.append(node); },
  });
  const elements = {
    "verify-run": { addEventListener(type, handler) { click = handler; } },
    "verify-status": {},
    "verify-result": { replaceChildren(node) { result = node; } },
    "allow-low-age": { checked: allowLowAge },
  };
  const document = {
    readyState: "complete",
    getElementById: id => elements[id],
    querySelectorAll: () => [{ value: "age18" }],
    createElement: element,
    createDocumentFragment: element,
  };
  const window = new EventTarget();
  window.location = { hostname, origin: "https://" + hostname };
  window.postMessage = ({ requestId, type }) => {
    if (timeout) return;
    const reply = type === "ULTIDEM_EXTENSION_GET_INFO"
      ? { type: "ULTIDEM_EXTENSION_INFO" }
      : extensionError
        ? { type: "ULTIDEM_ERROR", payload: { code: extensionError, message: "private extension text" } }
        : { type: "ULTIDEM_CREDENTIAL_PRESENTED", payload: { presentation: {} } };
    window.dispatchEvent(Object.assign(new Event("message"), { source: window, data: { requestId, ...reply } }));
  };
  const fetch = async (url, options) => {
    posts.push(JSON.parse(options.body));
    if (requestError) return Response.json({ error: requestError }, { status: 503 });
    return Response.json(url === "/verify/request" ? { request: { nonce: "test" }, unavailable } : verdict);
  };
  runInNewContext(source, { HTMLElement: class {}, customElements: { define() {} }, window, document, crypto, fetch, setTimeout: queueMicrotask, clearTimeout });
  await click();
  return result;
}

const noAnswer = "The One extension did not answer. Check that it is installed and unlocked.";
const local = " In the extension, turn on Settings → Advanced → Allow localhost pages, then reload this page.";
const unavailable = "The verification service is unavailable. Please try again later.";
const retry = "This verification request expired or was already used. Please try again.";
const declined = "You declined the verification request. You can try again when you're ready.";
const mismatch = "That approval came from a different One ID than the one you signed in with. Switch back to that One ID, or sign out and sign in with this one.";

for (const [options, expected] of [
  [{ timeout: true }, noAnswer + local],
  [{ timeout: true, hostname: "127.0.0.1" }, noAnswer + local],
  [{ timeout: true, hostname: "example.org" }, noAnswer],
  [{ extensionError: "USER_DECLINED" }, declined],
  [{ extensionError: "UNKNOWN" }, "Verification failed"],
  [{ requestError: "client_binding_unavailable" }, unavailable],
  [{ requestError: "fact_definitions_unavailable" }, unavailable],
  [{ requestError: "private server text" }, "Verification failed"],
  [{ verdict: { verified: false, reason: "SUBJECT_NOT_SIGNED_IN_USER" } }, mismatch],
  [{ verdict: { verified: false, reason: "NONCE_UNKNOWN_OR_REPLAYED" } }, retry],
  [{ verdict: { verified: false, reason: "ISSUER_KEYS_UNAVAILABLE" } }, unavailable],
  [{ verdict: { verified: false, reason: "constructor", message: "private" } }, "Verification failed"],
  [{ verdict: { verified: false, reason: "UNKNOWN_REASON" } }, "Verification failed"],
]) {
  test(`verification failure ${JSON.stringify(options)}`, async () => {
    assert.equal((await verify(options)).textContent, expected);
  });
}

test("show each retry hint from the saved request once", async () => {
  const checks = ["age18", "name", "citizen_us"].map(id => ({
    id, label: id, status: "not_proven", hint: id === "citizen_us" ? "Passport help" : "Option help",
  }));
  const result = await verify({ verdict: { verified: true, checks, nameMatchesProfile: null } });
  assert.deepEqual(result.children.map(node => node.textContent).filter(text => text?.endsWith("help")),
    ["Option help", "Passport help"]);
});

const signedOut = "Verified, but not saved — you're not signed in.";
const partial = "Proven checks were saved to your account.";
for (const [description, statuses, unavailable, saved, unsaved] of [
  ["all", ["verified", "verified"], [], "Saved to your account.", signedOut],
  ["some", ["not_proven", "verified"], [], partial, signedOut],
  ["none", ["not_proven", "not_proven"], [], null, null],
  ["one unavailable", ["verified"], ["email"], partial, signedOut],
  ["empty", [], [], null, null],
]) {
  for (const recorded of [true, false]) {
    test(`save notice with ${description} proven, signed ${recorded ? "in" : "out"}`, async () => {
      const checks = statuses.map((status, i) => {
        const id = i === 0 ? "age18" : "email";
        return { id, label: id, status };
      });
      const verdict = { verified: true, recorded, checks, nameMatchesProfile: null };
      const result = await verify({ verdict, unavailable });
      assert.ok(result.children.some(node => node.className === "check-list"));
      const notices = result.children.filter(node => node.className?.startsWith("notice"));
      const expected = recorded ? saved : unsaved;
      assert.deepEqual(notices.map(node => node.textContent), expected ? [expected] : []);
    });
  }
}

test("the page sends the age option only when minting and labels an estimate without an unlock link", async () => {
  const posts = [];
  const verdict = {
    verified: true, recorded: true, nameMatchesProfile: null,
    checks: [{ id: "age18", label: "Over 18", status: "verified", level: "low", evidence: ", from an age estimate" }],
  };
  const result = await verify({ allowLowAge: true, posts, verdict });
  assert.deepEqual(posts, [{ checks: ["age18"], allowLowAge: true }, { nonce: "test", presentation: {} }]);
  assert.equal(result.children[0].children[0].children[0].textContent, "Over 18, from an age estimate");
  assert.equal(result.children.some(node => node.className === "actions"), false);
});

test("the profile sends the option only when minting and displays the server verdict", async () => {
  const age = await readFile(new URL("../node-express/public/age.js", import.meta.url), "utf8");
  const [option, redirect, direct, status] = [{ checked: true }, {}, {}, {}];
  let reason = "NOT_PROVEN_OPTIONAL";
  const posts = [];
  const window = new EventTarget();
  const location = { origin: "http://localhost", assign(url) { this.url = url; } };
  window.location = location;
  window.postMessage = ({ requestId, type }) => {
    const info = type === "ULTIDEM_EXTENSION_GET_INFO";
    const data = { requestId, type: info ? "ULTIDEM_EXTENSION_INFO" : "ULTIDEM_CREDENTIAL_PRESENTED",
      payload: { presentation: { private: "never shown" } } };
    window.dispatchEvent(Object.assign(new Event("message"), { source: window, data }));
  };
  const fetch = async (url, options) => {
    if (url === "/age/result") return Response.json({ proof: null });
    posts.push([url, JSON.parse(options.body)]);
    return Response.json(url === "/age/request" ? { request: { nonce: "issued" } } : { reason });
  };
  let component;
  runInNewContext(age, {
    window, location, crypto, setTimeout, clearTimeout, fetch, HTMLElement: class {},
    customElements: { define(name, ctor) { component = new ctor(); } },
  });
  component.style = {};
  component.querySelector = selector => selector === "input" ? option : status;
  component.querySelectorAll = () => [redirect, direct];
  component.connectedCallback();
  redirect.onclick();
  assert.equal(location.url, "/age?allowLowAge=1");
  await direct.onclick();
  assert.deepEqual(posts, [
    ["/age/request", { allowLowAge: true }],
    ["/age/verify", { nonce: "issued", presentation: { private: "never shown" } }],
  ]);
  assert.equal(status.textContent, "not proven. Not proven means the proof was too weak or missing. If it was missing, this site cannot tell why.");
  option.checked = false;
  reason = "NOT_PROVEN";
  await direct.onclick();
  assert.equal(status.textContent, "not proven. Not proven means the proof was too weak or missing. If it was missing, this site cannot tell why. If you have an age estimate or a scanned driving licence, turn on “Also accept weaker checks” and try again.");
});

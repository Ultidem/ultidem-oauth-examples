import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { promisify } from "node:util";
import { runInNewContext } from "node:vm";

const root = new URL("../", import.meta.url);
const { stdout } = await promisify(execFile)("git", ["ls-files", "*/extension-signin.js"], { cwd: root });
const scripts = stdout.trim().split("\n");
assert.ok(scripts[0], "No sign-in scripts found");

for (const state of ["loading", "complete"]) {
  for (const file of scripts) {
    test(`${file} at ${state}`, async () => {
      const source = await readFile(new URL(file, root), "utf8");
      const document = new EventTarget();
      const status = {};
      document.readyState = state;
      document.getElementById = id => id === "ext-status" ? status : { replaceChildren() {} };
      const window = new EventTarget();
      window.location = { origin: "http://localhost" };
      let probes = 0;
      window.postMessage = () => { probes++; };
      const context = { document, window, crypto, setTimeout: () => 1 };
      runInNewContext(source, context);
      runInNewContext(source, context);
      if (state === "loading") {
        assert.equal(probes, 0);
        document.readyState = "interactive";
        document.dispatchEvent(new Event("DOMContentLoaded"));
      }
      assert.equal(probes, 1);
      // Replace the button as a client-side navigation would.
      for (let n = 1; n <= 2; n++) {
        const button = { dataset: {}, closest: selector => selector === "#ext-signin" && button };
        const event = new Event("click");
        Object.defineProperty(event, "target", { value: button });
        document.dispatchEvent(event);
        assert.equal(button.disabled, true);
        assert.equal(probes, n + 1);
      }
    });
  }

  test(`verification buttons at ${state}`, async () => {
    const button = new EventTarget();
    const status = {};
    const document = Object.assign(new EventTarget(), {
      readyState: state,
      querySelectorAll: () => [],
      getElementById: id => ({ "verify-run": button, "verify-status": status })[id],
    });
    const source = await readFile(new URL("node-express/public/verify.js", root), "utf8");
    const age = await readFile(new URL("node-express/public/age.js", root), "utf8");
    runInNewContext(age + "\n" + source, {
      document, window: { location: {} }, HTMLElement: class {}, customElements: { define() {} },
    });
    if (state === "loading") document.dispatchEvent(new Event("DOMContentLoaded"));
    button.dispatchEvent(new Event("click"));
    assert.equal(status.textContent, "Tick at least one check.");
  });
}

const localhostHint = " On localhost, first turn on Settings, Advanced, Allow localhost pages in the extension, then reload this page.";
for (const [hostname, suffix] of [["localhost", localhostHint], ["127.0.0.1", localhostHint], ["example.com", ""]]) {
  test(`missing extension help follows the current button on load and click on ${hostname}`, async () => {
    const source = await readFile(new URL("node-express/public/extension-signin.js", root), "utf8");
    const home = "This button needs the One browser extension, and it did not answer in this browser. Install or unlock it and try again, or use the main Sign in with One button, which also works with the One app on your phone.";
    const profile = "This check needs the One browser extension, and it did not answer in this browser. Your sign-in is not affected.";
    for (const signedIn of [false, true]) {
      let click, shown;
      const button = { dataset: signedIn ? { oauthSub: "original" } : {}, closest: () => button };
      const result = { replaceChildren(child) { shown = child?.textContent; } };
      const elements = { "ext-signin": button, "ext-result": result, "ext-status": {} };
      const document = {
        readyState: "complete",
        getElementById: id => elements[id],
        createElement: () => ({ style: {} }),
        addEventListener: (_, handler) => { click = handler; },
      };
      const window = Object.assign(new EventTarget(), { location: { hostname }, postMessage() {} });
      runInNewContext(source, { document, window, crypto, setTimeout: queueMicrotask, clearTimeout });
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(shown, (signedIn ? profile : home) + suffix);
      button.dataset = signedIn ? {} : { oauthSub: "original" };
      await click({ target: button });
      assert.equal(shown, (signedIn ? home : profile) + suffix);
    }
  });
}

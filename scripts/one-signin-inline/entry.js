/*
 * The source of every example's `one-signin-inline.js`: the "Sign in with
 * One" button's two ways of leaving the page, from @ultidem/sdk/button, and a
 * switch between them. `scripts/build-one-signin-inline.sh` bundles it, with
 * the SDK, into one plain script that any stack can serve as a static file.
 *
 * Markup, in every example:
 *
 *   <div data-one-signin issuer="https://oauth.ultidem.com">
 *     <a class="one-signin" href="/login">…Sign in with One</a>
 *   </div>
 *   <script src="/one-signin-inline.js" defer></script>
 *
 * Without the script (or JavaScript) the link is a plain link to the app's
 * own sign-in route. Redirect opens the provider’s page in the browser.
 * Inline displays it in a frame on the current page if the app owner
 * has verified its domain at developer.ultidem.com, and only on that
 * domain. Other sites, including localhost, fall back to a redirect.
 *
 * The choice is kept in localStorage for the next visit. The switch is
 * styled by a constructed stylesheet, so a Content Security Policy without
 * 'unsafe-inline' styles still allows it.
 */
import { attachSignInHandoff } from "../../conformance/node_modules/@ultidem/sdk/dist/button/handoff.js";
import { attachSignInPortal } from "../../conformance/node_modules/@ultidem/sdk/dist/button/portal.js";

const KEY = "one-example-open-mode";
const MODES = [
  ["handoff", "Redirect"],
  ["portal", "Inline"],
];

const CSS = `
.one-open-mode { display: inline-flex; align-items: center; margin: 0; vertical-align: middle; padding: 3px; border: 1px solid color-mix(in srgb, currentColor 22%, transparent); border-radius: 999px; }
.one-open-mode legend { float: left; padding: 0 0.6rem 0 0.55rem; font-size: 0.8rem; opacity: 0.75; }
.one-open-mode label { position: relative; padding: 0.3rem 0.8rem; border-radius: 999px; font-size: 0.85rem; font-weight: 600; opacity: 0.75; cursor: pointer; }
.one-open-mode input { position: absolute; inset: 0; margin: 0; opacity: 0; cursor: pointer; }
.one-open-mode label:has(input:checked) { opacity: 1; background: color-mix(in srgb, currentColor 12%, transparent); }
.one-open-mode label:has(input:focus-visible) { outline: 2px solid #6d28d9; outline-offset: 2px; }
.one-open-note { flex-basis: 100%; margin: 0.25rem 0 0; font-size: 0.8rem; opacity: 0.75; max-width: 34rem; }
`;

const styled = new WeakSet();
const style = (doc) => {
  if (styled.has(doc)) return;
  styled.add(doc);
  const sheet = new CSSStyleSheet();
  sheet.replaceSync(CSS);
  doc.adoptedStyleSheets = [...doc.adoptedStyleSheets, sheet];
};

const kept = () => {
  try {
    const value = localStorage.getItem(KEY);
    return MODES.some(([mode]) => mode === value) ? value : "handoff";
  } catch {
    return "handoff";
  }
};

const keep = (value) => {
  try {
    localStorage.setItem(KEY, value);
  } catch {
    // private mode: the choice lasts for this page only
  }
};

let switches = 0;
const enhance = (root) => {
  attachSignInHandoff(root);
  attachSignInPortal(root);
  style(root.ownerDocument);
  const doc = root.ownerDocument;
  const id = `one-open-note-${++switches}`;

  const group = doc.createElement("fieldset");
  group.className = "one-open-mode";
  group.setAttribute("aria-describedby", id);
  const legend = doc.createElement("legend");
  legend.textContent = "Open sign-in";
  group.append(legend);
  const radios = MODES.map(([mode, label]) => {
    const wrap = doc.createElement("label");
    const input = doc.createElement("input");
    input.type = "radio";
    input.name = `one-open-mode-${switches}`;
    input.value = mode;
    wrap.append(input, ` ${label}`);
    group.append(wrap);
    return input;
  });

  const note = doc.createElement("p");
  note.className = "one-open-note";
  note.id = id;
  note.textContent =
    "Inline works only on a domain verified at developer.ultidem.com. Anywhere else, the sign-in page opens instead.";

  const set = (mode) => {
    root.setAttribute("transition", mode);
    for (const radio of radios) radio.checked = radio.value === mode;
  };
  for (const radio of radios) {
    radio.addEventListener("change", () => {
      keep(radio.value);
      set(radio.value);
    });
  }
  set(kept());
  root.append(group, note);
};

const enhanced = new WeakSet();
const scan = () => {
  for (const root of document.querySelectorAll("[data-one-signin]")) {
    if (enhanced.has(root)) continue;
    enhanced.add(root);
    enhance(root);
  }
};
// Pages that render after load (a React app) get the switch when the button
// appears.
const start = () => {
  scan();
  new MutationObserver(scan).observe(document.body, { childList: true, subtree: true });
};
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
else start();

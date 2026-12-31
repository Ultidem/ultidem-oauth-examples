// Scan tracked text, including workflow files, generated bundles and manifests.
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { promisify } from "node:util";
import assert from "node:assert/strict";

const patterns = [
  /<\/?[\w.:-]+-context\b|localhost[:]37700\b/iu,
  /\badr[-_ ]?\d+\b/iu,
  // Public standards, build labels and example values also contain numbers.
  /(?<![\w-])(?!(?:BLS12|ISO|LICENSE|MWRAPPER|SHA3?|UTF|alpha|email|expiresAt|grid|identity|jws|maven|ubuntu)-)[a-z]{2,}\d*-\d+\b/iu,
  /\broadmap +\d+[-.]\d+\b/iu,
  /(?:\/home\/|\/Users\/|~\/git\/|[a-z]:\\Users\\)/iu,
  /docs\/browser-sign-in\.md/iu,
];
// Match complete names, including suffixes, in paths, prose and string literals.
const publicNames = new Set([
  // Public repositories and protocol identifiers.
  "node-sdk", "oauth-examples", "client-binding", "credential-issuers",
  "nym-v1", "age", "document", "document-low", "email", "identity",
  // Package names, build artifacts, assets and the Python User-Agent.
  "sdk", "verify", "logo", "logo-dark", "facts", "oauth-example",
  "example", "example-nextjs-authjs", "example-node-express", "example-react-spa",
  "example-resource-server", "example-resource-server-node", "example-spa-vanilla-pkce",
  "example-tor-onion", "examples-conformance", "presentation-verifier",
  "spring-boot-example", "spring-boot-example-1",
  // Temporary file prefixes, onion challenge and example key IDs.
  "client-binding-", "conformance-", "requests-", "verifier-",
  "onion-verification-", "onion-verification-xxxx", "email-2026-09", "identity-2026-09",
]);

function unknownName(text) {
  // This exact directory persists the Tor hidden service key across restarts.
  const serviceDir = "/var/lib/tor/ultidem-" + "oauth";
  text = text.replaceAll(new RegExp(serviceDir + "(?=/|\\s|$)", "gu"), "");
  for (const [, name] of text.matchAll(/ultidem-([a-z0-9_][a-z0-9_-]*)/giu)) {
    if (!publicNames.has(name.toLowerCase())) return true;
  }
  return false;
}

function internal(text) {
  return unknownName(text) || patterns.some(pattern => pattern.test(text));
}
for (const marker of ["ISSUE"+"-123", "<tool-"+"context>", "localhost:"+"37700", "ultidem-"+"unknown", "ultidem-node-sdk"+"-unknown", "docs/browser-"+"sign-in.md"]) {
  assert(internal(marker));
}
assert(!internal("https://github.com/Ultidem/ultidem-oauth-examples"));

const { stdout } = await promisify(execFile)("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
for (const file of stdout.split("\0").filter(Boolean)) {
  if (/(^|\/)\.env/i.test(file)) continue;
  // The index still lists files deleted in the working tree.
  let bytes;
  try {
    bytes = await readFile(file);
  } catch (error) {
    if (error.code === "ENOENT") continue;
    throw error;
  }
  if (internal(file) || (!bytes.includes(0) && internal(bytes.toString()))) {
    console.error("Internal reference in " + file);
    process.exitCode = 1;
  }
}

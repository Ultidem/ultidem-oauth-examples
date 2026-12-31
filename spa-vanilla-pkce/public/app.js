/**
 * Sign in with One — vanilla browser JS, no libraries.
 *
 * The browser does the whole PKCE authorization-code flow itself:
 *   1. generate code_verifier + S256 code_challenge + state (Web Crypto)
 *   2. redirect to Ultidem's authorization endpoint
 *   3. come back to /callback?code=...&state=...
 *   4. POST the code to OUR tiny backend (/token), which adds the client
 *      secret and forwards to Ultidem's token endpoint. Ultidem only issues
 *      tokens to confidential clients, so the secret must live server-side —
 *      this is the "backend-for-frontend" pattern OAuth 2.1 recommends for
 *      SPAs anyway.
 *   5. decode and display the claims. Only the subject is logged by default.
 */

const $ = (id) => document.getElementById(id);

// The `name` claim is optional — compose it from given/family when absent.
const displayName = (claims) =>
  claims.name ||
  [claims.given_name, claims.family_name].filter(Boolean).join(" ") ||
  "(no name shared)";

// --- tiny PKCE toolkit (this is all PKCE is) -------------------------------

const b64url = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const randomString = () => b64url(crypto.getRandomValues(new Uint8Array(32)));

const s256 = async (text) =>
  b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));

// Decode for display only. The relay already verified the ML-DSA-87 signature.
const decodeJwtPayload = (jwt) =>
  JSON.parse(new TextDecoder().decode(
    Uint8Array.from(atob(jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")),
      (c) => c.charCodeAt(0))));

// --- the flow --------------------------------------------------------------

async function login() {
  const { authorization_endpoint, client_id } =
    await (await fetch("/config")).json();

  const verifier = randomString();
  const state = randomString();
  // The nonce binds the ID token to this request; the backend checks it.
  const nonce = randomString();
  sessionStorage.setItem("pkce_verifier", verifier);
  sessionStorage.setItem("oauth_state", state);
  sessionStorage.setItem("oauth_nonce", nonce);

  const params = new URLSearchParams({
    response_type: "code",
    client_id,
    redirect_uri: `${location.origin}/callback`,
    scope: "openid profile email",
    state,
    nonce,
    code_challenge: await s256(verifier),
    code_challenge_method: "S256",
  });
  location.assign(`${authorization_endpoint}?${params}`);
}

async function handleCallback() {
  const params = new URLSearchParams(location.search);
  if (params.get("error")) {
    throw new Error("Sign-in failed");
  }
  if (!params.get("state") || params.get("state") !== sessionStorage.getItem("oauth_state")) {
    throw new Error("state mismatch — possible CSRF, aborting");
  }

  // Our backend relay adds the client secret and calls Ultidem's token
  // endpoint, then also fetches userinfo with the access token.
  const response = await fetch("/token", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      code: params.get("code"),
      code_verifier: sessionStorage.getItem("pkce_verifier"),
      nonce: sessionStorage.getItem("oauth_nonce"),
      redirect_uri: `${location.origin}/callback`,
    }),
  });
  if (!response.ok) throw new Error("Sign-in failed");
  const { id_token, userinfo } = await response.json();

  sessionStorage.removeItem("pkce_verifier");
  sessionStorage.removeItem("oauth_state");
  sessionStorage.removeItem("oauth_nonce");

  const idClaims = decodeJwtPayload(id_token);
  sessionStorage.setItem("session", JSON.stringify({ idClaims, userinfo }));

  console.log("================ Sign in with One ================");
  console.log("sub         :", idClaims.sub);
  if (sessionStorage.getItem("DEBUG_CLAIMS") === "1") console.log(idClaims, userinfo);

  history.replaceState(null, "", "/"); // drop ?code=... from the URL
}

// The extension button reads the current subject when clicked.
function renderExtensionSignIn(session) {
  const button = $("ext-signin");
  if (session) {
    $("ext-heading").textContent = "Same subject, no redirect";
    $("ext-intro").textContent =
      `Your OAuth sub is ${session.idClaims.sub}. ` +
      "Sign in again with the One extension. The server checks a fresh proof " +
      "and compares its subject with the one from your redirect sign-in.";
    button.textContent = "Prove it's the same subject";
    button.dataset.oauthSub = session.idClaims.sub;
  } else {
    $("ext-heading").textContent = "Or: sign in directly with the browser extension";
    $("ext-intro").textContent =
      "No redirect. The relay mints a presentation request with a " +
      "single-use nonce; the One extension answers with zero-knowledge " +
      "proofs over the credentials it holds, bound to this origin and that " +
      "request; the relay verifies them offline. The sub is " +
      "your pseudonym for this app — the same one the OAuth flow yields, " +
      "and other apps receive different pseudonyms.";
    button.textContent = "Sign in with the One extension";
    delete button.dataset.oauthSub;
  }
}

function render() {
  const session = JSON.parse(sessionStorage.getItem("session") ?? "null");
  $("signed-out").hidden = !!session;
  $("signed-in").hidden = !session;
  renderExtensionSignIn(session);
  $("age").replaceChildren(...(session ? [document.createElement("one-age")] : []));
  if (!session) return;
  const { idClaims, userinfo } = session;
  $("who").replaceChildren(document.createElement("strong"), " ");
  $("who").querySelector("strong").textContent = displayName(userinfo);
  if (userinfo.email) {
    $("who").append(`<${userinfo.email}> `);
    // An email claim is only ever released from a valid email-fact proof, so
    // its presence IS the verification; there is no email_verified flag. See
    // ../ACCOUNT-VERIFICATION.md. Built via textContent so the email never
    // lands as raw HTML.
    const badge = document.createElement("span");
    badge.style.color = "green";
    badge.textContent = "(verified by credential)";
    $("who").append(badge);
  }
  $("id-claims").textContent = JSON.stringify(idClaims, null, 2);
  $("userinfo").textContent = JSON.stringify(userinfo, null, 2);
}

$("logout").addEventListener("click", () => {
  // Clear the relay's pending nonce and drop local claims even if offline.
  void fetch("/logout", { method: "POST" }).catch(() => {});
  sessionStorage.removeItem("session");
  render();
});

function showFailure() {
  document.body.insertAdjacentHTML("beforeend", '<p style="color:red">Sign-in failed</p>');
}

if (location.pathname === "/login") {
  // The button's link, in this tab or in its Inline frame: start the sign-in.
  login().catch(showFailure);
} else if (location.pathname === "/callback") {
  handleCallback().then(render).catch(showFailure);
} else {
  render();
  // The provider's origin, for the button's Inline mode.
  fetch("/config")
    .then((res) => res.json())
    .then(({ issuer_origin }) => $("one-signin").setAttribute("issuer", issuer_origin))
    .catch(() => {});
}

import { createHash } from "node:crypto";
import { mintNonce } from "./ultidem-verify.js";
import { ageError, ageParams, ageResult, ageToken } from "./age-check.js";
import { directAge } from "./age-direct.js";

// The relay starts a session only after verifying the sign-in ID token
// and matching UserInfo. Never use the SPA's sessionStorage for a check.
const sessions = new Map();
const sessionId = req => /(?:^|;\s*)ageSession=([^;]+)/u.exec(req.headers.cookie ?? "")?.[1];

export function setSession(req, res, origin, sub) {
  sessions.delete(sessionId(req));
  const id = sub ? mintNonce() : "";
  if (sub) {
    if (sessions.size >= 1024) sessions.delete(sessions.keys().next().value);
    sessions.set(id, { sub, expires: Date.now() + 3600_000 });
  }
  res.setHeader("Set-Cookie", [res.getHeader("Set-Cookie"),
    `ageSession=${id}; Path=/; Max-Age=${sub ? 3600 : 0}; HttpOnly; SameSite=Lax${origin.startsWith("https:") ? "; Secure" : ""}`,
  ].filter(Boolean));
}

export async function handleAge(req, res, url, body, { discovery, clientId, idTokens, exchange, sendJson, ...direct }) {
  res.setHeader("Cache-Control", "no-store");
  const session = sessions.get(sessionId(req));
  if (!session || session.expires <= Date.now()) return sendJson(res, 401, {});
  const redirectUri = direct.appOrigin + "/callback";
  if (req.method === "POST") {
    try {
      const result = await directAge(url.pathname, body, session, session.sub, direct);
      return sendJson(res, 200, result);
    } catch {
      return sendJson(res, 503, { reason: "SERVICE_UNAVAILABLE" });
    }
  }
  if (url.pathname === "/age/result") return sendJson(res, 200, ageResult(session));
  const redirect = location => res.writeHead(302, { location }).end();
  if (url.pathname === "/age") {
    const state = "age." + mintNonce();
    const nonce = mintNonce();
    const verifier = mintNonce();
    const allowLowAge = url.searchParams.get("allowLowAge") === "1";
    session.pending = { state, nonce, verifier, allowLowAge, expires: Date.now() + 300_000 };
    const params = new URLSearchParams({
      ...ageParams(allowLowAge), response_type: "code", client_id: clientId, redirect_uri: redirectUri,
      state, nonce, code_challenge_method: "S256", code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    });
    return redirect(discovery.authorization_endpoint + "?" + params);
  }
  const pending = session.pending;
  const params = url.searchParams;
  if (!pending || pending.state !== params.get("state") || pending.expires <= Date.now()) {
    ageError(session, "REQUEST_EXPIRED");
    return redirect("/");
  }
  delete session.pending;
  try {
    if (!params.get("code") || params.has("error") || (params.has("iss") && params.get("iss") !== discovery.issuer)) throw new Error();
    const tokens = await exchange({ code: params.get("code"), code_verifier: pending.verifier, redirect_uri: redirectUri });
    const checked = await idTokens.verify(tokens.id_token, { audience: clientId, nonce: pending.nonce });
    if (!checked.ok) throw new Error();
    ageToken(session, session.sub, checked.claims, pending.allowLowAge);
  } catch {
    ageError(session, params.get("error") === "access_denied" ? "DECLINED" : "REQUEST_EXPIRED");
  }
  redirect("/");
}

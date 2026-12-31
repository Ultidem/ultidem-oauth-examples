import * as client from "openid-client";
import { ageError, ageParams, ageResult, ageToken } from "./age-check.js";
import { directAge } from "./age-direct.js";

export function ageRoutes(app, { config, clientId, redirectUri, idTokens, ...direct }) {
  app.use("/age", (req, res, next) => {
    res.set("Cache-Control", "no-store");
    if (!req.session.user?.sub) return res.sendStatus(401);
    next();
  });
  app.get("/age/result", (req, res) => res.json(ageResult(req.session)));
  app.post(["/age/request", "/age/verify"], async (req, res) => {
    try {
      res.json(await directAge(req.path, req.body, req.session, req.session.user.sub, direct));
    } catch {
      res.status(503).json({ reason: "SERVICE_UNAVAILABLE" });
    }
  });

  app.get("/age", async (req, res, next) => {
    try {
      const state = "age." + client.randomState();
      const nonce = client.randomNonce();
      const codeVerifier = client.randomPKCECodeVerifier();
      const allowLowAge = req.query.allowLowAge === "1";
      req.session.ageRequest = { state, nonce, codeVerifier, allowLowAge, expires: Date.now() + 300_000 };
      res.redirect(client.buildAuthorizationUrl(config, {
        ...ageParams(allowLowAge), state, nonce, redirect_uri: redirectUri,
        code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
        code_challenge_method: "S256",
      }).href);
    } catch (error) { next(error); }
  });

  // Use the registered callback, but never enter the sign-in handler.
  app.get("/callback", async (req, res, next) => {
    if (!String(req.query.state).startsWith("age.")) return next();
    const session = req.session;
    if (!session.user?.sub) return res.sendStatus(401);
    const pending = session.ageRequest;
    if (!pending || pending.state !== req.query.state || pending.expires <= Date.now()) {
      ageError(session, "REQUEST_EXPIRED");
      return res.redirect("/profile");
    }
    delete session.ageRequest;
    try {
      const tokens = await client.authorizationCodeGrant(config, new URL(req.originalUrl, redirectUri), {
        pkceCodeVerifier: pending.codeVerifier, expectedState: pending.state, expectedNonce: pending.nonce,
      });
      const checked = await idTokens.verify(tokens.id_token, { audience: clientId, nonce: pending.nonce });
      if (!checked.ok) throw new Error();
      ageToken(session, session.user.sub, checked.claims, pending.allowLowAge);
    } catch {
      ageError(session, req.query.error === "access_denied" ? "DECLINED" : "REQUEST_EXPIRED");
    }
    res.redirect("/profile");
  });
}

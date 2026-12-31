import { createServer } from "node:http";
import { createIdTokenVerifier } from "@ultidem/sdk/oidc";

const issuer = process.env.ULTIDEM_ISSUER_URI ?? "https://oauth.ultidem.com";
const port = Number(process.env.PORT ?? 4014);
const clientId = process.env.ULTIDEM_AUDIENCE?.trim();
if (!clientId) throw new Error("Set ULTIDEM_AUDIENCE to the expected client ID");

const verifier = createIdTokenVerifier({ issuer, refreshIntervalMs: 30_000 });
const server = createServer(async (req, res) => {
  res.setHeader("Content-Type", "application/json");
  if (req.method !== "GET" || req.url !== "/api/me") {
    res.writeHead(404).end('{"error":"not_found"}');
    return;
  }

  const match = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? "");
  const result = match && await verifier.verify(match[1], {
    tokenType: "at+jwt", clientId, clockToleranceSeconds: 0,
  });
  if (result?.reason === "JWKS_UNAVAILABLE") {
    res.writeHead(503).end('{"error":"temporarily_unavailable"}');
    return;
  }
  if (!result?.ok) {
    res.writeHead(401, { "WWW-Authenticate": 'Bearer error="invalid_token"' })
      .end('{"error":"invalid_token"}');
    return;
  }
  console.log("verified token for sub", result.claims.sub);
  res.end(JSON.stringify({ verified: true, claims: result.claims }));
});

server.listen(port, "0.0.0.0");

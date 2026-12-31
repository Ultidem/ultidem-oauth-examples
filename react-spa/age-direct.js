import { ageEntry, agePresentation } from "./age-check.js";
import { verifyPresentation } from "./ultidem-verify.js";

// Keep the nonce in this browser's session and consume the original request
// before checking any proof. Sign-in requests cannot be used here.
export async function directAge(path, body, session, sub, { requests, factCatalog, issuerKeys, appOrigin }) {
  if (path === "/age/request") {
    const facts = await factCatalog.snapshot();
    const entry = ageEntry(facts, body.allowLowAge);
    if (!entry) return { reason: "no_checks_available" };
    const request = await requests.mint(appOrigin, [entry], facts.resolver);
    session.ageNonce = request.nonce;
    return { request };
  }

  const request = body.nonce === session.ageNonce && requests.take(body.nonce);
  if (!request) return { reason: "NONCE_UNKNOWN_OR_REPLAYED" };
  delete session.ageNonce;
  const [facts, keys] = await Promise.all([factCatalog.snapshot(), issuerKeys.keys()]);
  const result = await verifyPresentation({
    presentation: body.presentation, request, origin: appOrigin, issuerKeys: keys, facts,
  });
  return agePresentation(session, sub, request, facts, result);
}

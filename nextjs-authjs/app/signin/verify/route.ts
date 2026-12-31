/**
 * Direct sign-in, step 3 — verify the anonymous-credential presentation
 * offline with @ultidem/sdk's verifySignInPresentation:
 * structure against OUR stored copy of the request (consuming the single-use
 * nonce first), issuer keys from the discovery document, every BBS proof,
 * pseudonym equality across proofs, expiry on the definition's grid. No call
 * to Ultidem is made during sign-in. What comes back is this app's pseudonym
 * `sub` and the disclosed values. A disclosed email can link accounts.
 *
 * Require JSON and the nonce cookie issued to this browser.
 */
import { NextResponse } from "next/server";
import { APP_ORIGIN } from "@/lib/ultidem/config";
import {
  PRESENTATION_BODY_LIMIT_BYTES,
  acceptsJson, factSnapshot,
  issuerKeys,
  readLimitedBody,
  takePresentationRequest,
  verifyPresentation,
} from "@/lib/ultidem/presentation";

export async function POST(request: Request): Promise<NextResponse> {
  if (!acceptsJson(request)) return NextResponse.json({}, { status: 415 });
  // The wire contract's 64 KB presentation ceiling plus envelope slack,
  // enforced on the bytes actually READ: an oversized body stops the read
  // rather than being buffered and measured afterwards, and never reaches any
  // cryptography.
  const raw = await readLimitedBody(request, PRESENTATION_BODY_LIMIT_BYTES);
  if (raw === null) {
    return NextResponse.json({ verified: false, reason: "PRESENTATION_TOO_LARGE" });
  }
  let body: { nonce?: unknown; presentation?: unknown };
  try {
    body = JSON.parse(raw) as { nonce?: unknown; presentation?: unknown };
  } catch {
    return NextResponse.json({ verified: false, reason: "MALFORMED_PRESENTATION" }, { status: 400 });
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    return NextResponse.json({ verified: false, reason: "MALFORMED_PRESENTATION" }, { status: 400 });
  }

  // Consume first: whatever happens next, this nonce is spent.
  const nonce = /(?:^|;\s*)presentation=([^;]+)/u.exec(request.headers.get("cookie") ?? "")?.[1];
  const stored = nonce && nonce === body.nonce && takePresentationRequest(nonce);
  if (!stored) {
    return NextResponse.json({ verified: false, reason: "NONCE_UNKNOWN_OR_REPLAYED" });
  }

  let keys;
  let facts;
  try {
    [keys, facts] = await Promise.all([issuerKeys(), factSnapshot()]);
  } catch {
    return NextResponse.json({ verified: false, reason: "ISSUER_KEYS_UNAVAILABLE" });
  }

  const result = await verifyPresentation({
    presentation: body.presentation,
    request: stored,
    origin: APP_ORIGIN,
    keys,
    facts,
  });
  if (!result.ok) {
    // Stable SDK reason codes — fine to log; keep the user-facing message generic.
    console.warn(`direct sign-in rejected: ${result.reason}`);
    return NextResponse.json({ verified: false, reason: result.reason });
  }

  // `omitted` lists requested facts the user declined or does not hold —
  // indistinguishable by design. Sign-in itself never depends on them, but
  // anything that DOES (an email-gated feature, an age gate) must check this
  // list (or `credentials`) before proceeding. `ok: true` alone is not
  // "every requested credential was proven".

  console.log("======= Sign in with One, direct (presentation) =======");
  console.log(`sub          : ${result.sub}`);
  if (process.env.DEBUG_CLAIMS === "1") console.log(result.credentials);

  // This IS a sign-in: an app would mint its session here, keyed on `sub`.
  return NextResponse.json({
    verified: true,
    sub: result.sub,
    email: result.email,
    credentials: result.credentials,
    omitted: result.omitted,
  });
}

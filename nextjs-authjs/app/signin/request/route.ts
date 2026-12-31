/**
 * Direct sign-in, step 1 — mint the presentation request:
 * this site's canonical origin, its client binding, a fresh single-use nonce,
 * and the facts to ask for. Minted SERVER-side and remembered by nonce: a
 * page-built request would prove nothing, since the point is that THIS server
 * knows it asked for this sign-in, and the verifier recomputes the request
 * hash from the stored copy.
 *
 * No session required — this route is part of what *establishes* one, so a
 * logged-out visitor is exactly who is expected to call it.
 */
import { NextResponse } from "next/server";
import { APP_ORIGIN } from "@/lib/ultidem/config";
import {
  acceptsJson, readLimitedBody, factSnapshot,
  mintPresentationRequest,
  signInCredentials,
} from "@/lib/ultidem/presentation";

export async function POST(req: Request): Promise<NextResponse> {
  if (!acceptsJson(req)) return NextResponse.json({}, { status: 415 });
  try {
    const body = JSON.parse((await readLimitedBody(req)) ?? "");
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error();
  } catch {
    return NextResponse.json({}, { status: 400 });
  }
  let facts;
  try {
    facts = await factSnapshot();
  } catch {
    return NextResponse.json({ error: "fact_definitions_unavailable" }, { status: 503 });
  }
  try {
    const request = await mintPresentationRequest(
      APP_ORIGIN,
      signInCredentials(facts),
      facts.resolver,
    );
    const response = NextResponse.json({ request });
    response.cookies.set("presentation", request.nonce, {
      httpOnly: true, sameSite: "lax", secure: APP_ORIGIN.startsWith("https:"), maxAge: 300,
    });
    return response;
  } catch (error) {
    // The IdP would not hand out this client's binding (wrong client
    // credentials, an origin the client's redirect URIs do not name, an
    // outage). Without it the extension refuses the request anyway.
    console.error("presentation request not minted:", (error as Error).message);
    return NextResponse.json({ error: "client_binding_unavailable" }, { status: 503 });
  }
}

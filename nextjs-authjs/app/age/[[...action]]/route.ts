import { NextRequest, NextResponse } from "next/server";
import { ageAuth, ageSession } from "@/lib/age";
import { ageEntry, ageParams, agePresentation, ageResult } from "@/age-check";
import { APP_ORIGIN } from "@/lib/ultidem/config";
import {
  acceptsJson, factSnapshot, issuerKeys, mintPresentationRequest, readLimitedBody,
  takePresentationRequest, verifyPresentation,
} from "@/lib/ultidem/presentation";

export async function GET(req: NextRequest) {
  const session = await ageSession();
  if (!session) return new Response(null, { status: 401 });
  if (req.nextUrl.pathname === "/age/result") {
    return Response.json(ageResult(session), { headers: { "Cache-Control": "no-store" } });
  }
  if (req.nextUrl.pathname !== "/age") return new Response(null, { status: 404 });
  const allowLowAge = req.nextUrl.searchParams.get("allowLowAge") === "1";
  const url = new URL(await ageAuth(session).signIn("age", { redirect: false }, ageParams(allowLowAge)));
  const state = url.searchParams.get("state");
  if (!state) return new Response(null, { status: 503 });
  session.pending = { state, allowLowAge, expires: Date.now() + 300_000 };
  return NextResponse.redirect(url);
}

export async function POST(req: NextRequest) {
  if (!acceptsJson(req)) return new Response(null, { status: 415 });
  const session = await ageSession();
  if (!session) return new Response(null, { status: 401 });
  let body;
  try {
    body = JSON.parse((await readLimitedBody(req)) ?? "");
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error();
  } catch { return new Response(null, { status: 400 }); }
  try {
    if (req.nextUrl.pathname === "/age/request") {
      const facts = await factSnapshot();
      const entry = ageEntry(facts, body.allowLowAge);
      if (!entry) return Response.json({ reason: "no_checks_available" }, { status: 422 });
      const request = await mintPresentationRequest(APP_ORIGIN, [entry], facts.resolver);
      session.ageNonce = request.nonce;
      return Response.json({ request });
    }
    if (req.nextUrl.pathname !== "/age/verify") return new Response(null, { status: 404 });
    const request = session.ageNonce === body.nonce && takePresentationRequest(body.nonce);
    if (!request) return Response.json({ reason: "NONCE_UNKNOWN_OR_REPLAYED" });
    delete session.ageNonce;
    const [facts, keys] = await Promise.all([factSnapshot(), issuerKeys()]);
    const result = await verifyPresentation({ presentation: body.presentation, request, origin: APP_ORIGIN, keys, facts });
    return Response.json(agePresentation(session, session.sub, request, facts, result));
  } catch {
    return Response.json({ reason: "SERVICE_UNAVAILABLE" }, { status: 503 });
  }
}

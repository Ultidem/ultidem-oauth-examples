import { NextRequest, NextResponse } from "next/server";
import { ageAuth, ageSession } from "@/lib/age";
import { ageError } from "@/age-check";
import { APP_ORIGIN } from "@/lib/ultidem/config";

export async function GET(req: NextRequest) {
  const session = await ageSession();
  if (!session) return new Response(null, { status: 401 });
  const pending = session.pending;
  const params = req.nextUrl.searchParams;
  if (pending && pending.state === params.get("state") && pending.expires > Date.now()) {
    delete session.pending;
    const response = await ageAuth(session, pending).handlers.GET(req);
    if (response.headers.get("location") === APP_ORIGIN + "/") return response;
  }
  ageError(session, params.get("error") === "access_denied" ? "DECLINED" : "REQUEST_EXPIRED");
  return NextResponse.redirect(new URL("/", APP_ORIGIN));
}

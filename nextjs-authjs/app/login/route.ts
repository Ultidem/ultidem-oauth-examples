import { NextResponse, type NextRequest } from "next/server";
import { signIn } from "@/auth";
import { mayStartSignIn } from "@/lib/sign-in";

export const dynamic = "force-dynamic";

/**
 * GET /login: the button's link (see lib/sign-in.ts). From this app's own
 * pages it starts the sign-in, a redirect to the provider; from anywhere else
 * it goes to the home page, where the button is.
 */
export async function GET(request: NextRequest): Promise<Response> {
  if (!mayStartSignIn(request.headers)) return NextResponse.redirect(new URL("/", request.url));
  await signIn("ultidem"); // throws Next's redirect to the provider
  return NextResponse.redirect(new URL("/", request.url));
}

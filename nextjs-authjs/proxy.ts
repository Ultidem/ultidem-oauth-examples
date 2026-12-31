import type { NextRequest } from "next/server";

// The home page's sign-out action expects a browser form.
export const config = { matcher: "/" };

export function proxy(request: NextRequest) {
  if (request.method === "POST" && request.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return new Response("Expected form", { status: 415 });
  }
}

/**
 * GET /login starts a sign-in only for this app's own pages (lib/sign-in.ts):
 * the browser's Sec-Fetch-Site says where the request came from.
 */
import { describe, expect, it } from "vitest";
import { mayStartSignIn } from "@/lib/sign-in";

const from = (site: string | null): Headers => new Headers(site === null ? {} : { "sec-fetch-site": site });

describe("mayStartSignIn", () => {
  it("starts a sign-in from this app's own pages (the button, or its Inline frame)", () => {
    expect(mayStartSignIn(from("same-origin"))).toBe(true);
  });

  it("does not for a link on another site, a typed address, or a browser that does not say", () => {
    expect(mayStartSignIn(from("cross-site"))).toBe(false);
    expect(mayStartSignIn(from("same-site"))).toBe(false);
    expect(mayStartSignIn(from("none"))).toBe(false);
    expect(mayStartSignIn(from(null))).toBe(false);
  });
});

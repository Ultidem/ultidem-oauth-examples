/**
 * The "Sign in with One" button's link, and its Inline mode.
 *
 * The button is a link to GET /login (app/login/route.ts), so that its Inline
 * mode (public/one-signin-inline.js) can open the sign-in in a frame on the
 * home page. Auth.js starts a sign-in only from a POST with its CSRF token or
 * from server code, so that a link on another site cannot start one here.
 * /login starts it from server code, and only when the browser says the
 * request came from this app's own pages: `Sec-Fetch-Site: same-origin`,
 * which another site cannot make a browser send.
 */

/** Whether a GET /login may start a sign-in: only from this app's own pages. */
export function mayStartSignIn(headers: Headers): boolean {
  return headers.get("sec-fetch-site") === "same-origin";
}

/**
 * The provider's origin, for the button's Inline mode: the sign-in page in
 * the frame is obeyed only when it comes from here.
 */
export const ISSUER_ORIGIN: string = new URL(process.env.ULTIDEM_ISSUER_URI ?? "https://oauth.ultidem.com").origin;

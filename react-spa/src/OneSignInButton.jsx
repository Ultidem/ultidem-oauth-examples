/**
 * The standard "Sign in with One" button (https://developer.ultidem.com/docs/sign-in-button)
 * as a React component. Its look is ./one-signin.css, a copy of the stylesheet
 * that page publishes: import it once, then use this anywhere.
 */
import { useEffect, useId, useRef } from "react";
import { attachSignInHandoff } from "@ultidem/sdk/button";
import "./one-signin.css";

const GRADIENT_STOPS = (
  <>
    <stop offset="0%" stopColor="#5000dd" />
    <stop offset="55%" stopColor="#6937f5" />
    <stop offset="100%" stopColor="#aa00a5" />
  </>
);

/**
 * The One wordmark, as one.ultidem.com draws it: the "o" carries the brand
 * gradient, "ne" take the text colour. The "e" is Geologica's (SIL Open Font
 * License). Sized by height; there are no ascenders.
 */
export function OneWordmark({ height = 26, className }) {
  const gradientId = useId();
  return (
    <svg
      className={className}
      viewBox="0 0 167.3 50"
      height={height}
      width={(height * 167.3) / 50}
      fill="none"
      strokeWidth="13"
      role="img"
      aria-label="One"
    >
      <defs>
        <linearGradient id={gradientId} gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="0" y2="50">
          {GRADIENT_STOPS}
        </linearGradient>
      </defs>
      <circle cx="25" cy="25" r="18.5" stroke={`url(#${gradientId})`} />
      <path d="M65.5 50 V25 A18.5 18.5 0 0 1 102.5 25 V50" stroke="currentColor" />
      <path
        d="M143.93 50Q136.2 50 130.35 46.87Q124.51 43.74 121.26 38.12Q118 32.51 118 25.01Q118 19.55 119.89 14.97Q121.78 10.39 125.22 7.04Q128.65 3.69 133.3 1.84Q137.95 0 143.5 0Q149.59 0 154.36 2.15Q159.12 4.3 162.24 8.16Q165.37 12.02 166.6 17.21Q167.84 22.39 166.8 28.48H130.63Q130.64 31.73 132.35 34.17Q134.07 36.61 137.17 37.98Q140.27 39.35 144.41 39.35Q148.54 39.35 152.27 38.22Q156.01 37.1 159.32 34.8L163.85 44.16Q161.64 45.9 158.27 47.22Q154.89 48.54 151.13 49.27Q147.38 50 143.93 50ZM131.46 19.07H153.71Q153.61 14.91 150.83 12.49Q148.05 10.07 143.15 10.07Q138.29 10.07 135.09 12.49Q131.9 14.91 131.46 19.07Z"
        fill="currentColor"
      />
    </svg>
  );
}

const LABELS = {
  signin: "Sign in with One",
  signup: "Sign up with One",
  continue: "Continue with One",
};

/**
 * @param {object}   props
 * @param {Function} [props.onClick]
 * @param {string}   [props.href]     render as a link instead of a button
 * @param {"signin"|"signup"|"continue"|"icon"} [props.text]  the words; "icon" is the ring alone
 * @param {"light"|"dark"}           [props.theme]
 * @param {"pill"|"rect"}            [props.shape]
 * @param {"small"|"medium"|"large"} [props.size]
 * @param {boolean} [props.block]     fill the container's width
 * @param {boolean} [props.disabled]
 * @param {boolean} [props.handoff]   play the handoff on a link (default); false when
 *                                    the page attaches it itself (one-signin-inline.js)
 *
 * As a link it hands off to the sign-in page (the ring grows into its first
 * frame while the browser loads it). As a button, call `playSignInHandoff()`
 * from `@ultidem/sdk/button` just before you navigate; see useUltidemAuth.js.
 */
export function OneSignInButton({
  onClick,
  href,
  text = "signin",
  theme = "light",
  shape = "pill",
  size = "large",
  block = false,
  disabled = false,
  handoff = true,
}) {
  const icon = text === "icon";
  const link = useRef(null);
  useEffect(
    () => (href && handoff && link.current ? attachSignInHandoff(link.current) : undefined),
    [href, handoff],
  );
  const className = [
    "one-signin",
    theme === "dark" && "one-signin--dark",
    shape === "rect" && "one-signin--rect",
    size !== "medium" && `one-signin--${size}`,
    icon ? "one-signin--icon" : block && "one-signin--block",
  ]
    .filter(Boolean)
    .join(" ");
  const label = icon ? LABELS.signin : LABELS[text];
  const inner = (
    <>
      <span className="one-signin__mark" aria-hidden="true" />
      {icon ? null : label}
    </>
  );

  if (href) {
    return (
      <a ref={link} className={className} href={href} aria-label={icon ? label : undefined}>
        {inner}
      </a>
    );
  }
  return (
    <button
      type="button"
      className={className}
      onClick={onClick}
      disabled={disabled}
      aria-label={icon ? label : undefined}
    >
      {inner}
    </button>
  );
}

import type { ReactNode } from "react";

export const metadata = { title: "One Next.js example" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        {/* The standard Sign in with One button's stylesheet. */}
        <link rel="stylesheet" href="/one-signin.css" />
      </head>
      <body
        style={{ fontFamily: "system-ui", maxWidth: "40rem", margin: "4rem auto" }}
      >
        {children}
      </body>
    </html>
  );
}

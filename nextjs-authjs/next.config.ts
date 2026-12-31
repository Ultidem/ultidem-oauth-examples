import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // The credential engine resolves files at runtime with import.meta.resolve.
  // Keep both packages unbundled so Node can load those files.
  serverExternalPackages: ["@ultidem/sdk", "@digitalbazaar/bbs-signatures"],
};

export default nextConfig;

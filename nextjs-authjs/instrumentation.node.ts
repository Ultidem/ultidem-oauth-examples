export async function validateConfig(): Promise<void> {
  try {
    const secret = process.env.AUTH_SECRET?.trim();
    if (!secret || ["change-me", "dev-only-change-me"].includes(secret))
      throw new Error("Generate AUTH_SECRET with openssl rand -hex 32");
    await import("./lib/ultidem/config");
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(message);
    console.error("refusing to start");
    // Next logs preparation errors and keeps serving unless we exit.
    process.exit(1);
  }
}

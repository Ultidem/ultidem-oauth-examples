/**
 * The presentation-body ceiling on POST /signin/verify, enforced on the bytes
 * actually READ.
 *
 * `Content-Length` is attacker-authored and a chunked body has none, and
 * `await request.text()` has already spent the memory the ceiling exists to
 * protect by the time you could measure it. So the test is not only "an
 * oversized body is rejected" but "the read stopped at the ceiling".
 */
import { describe, expect, it } from "vitest";
import {
  PRESENTATION_BODY_LIMIT_BYTES,
  readLimitedBody,
} from "@/lib/ultidem/presentation";
import { POST } from "@/app/signin/verify/route";

const CHUNK = 8 * 1024;

/** A body that never ends, counting the bytes the server actually pulls. */
function endlessBody(): { request: Request; pulled: () => number } {
  let pulled = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulled += CHUNK;
      controller.enqueue(new Uint8Array(CHUNK).fill(0x61));
    },
  });
  const request = new Request("http://localhost:4002/signin/verify", {
    method: "POST",
    body: stream,
    headers: { "content-type": "application/json" },
    // Node's fetch requires this for a streaming request body.
    duplex: "half",
  } as RequestInit & { duplex: "half" });
  return { request, pulled: () => pulled };
}

describe("presentation body ceiling", () => {
  it("reads a body under the ceiling whole", async () => {
    const body = JSON.stringify({ nonce: "x".repeat(43) });
    const request = new Request("http://localhost:4002/signin/verify", {
      method: "POST",
      body,
    });
    await expect(readLimitedBody(request)).resolves.toBe(body);
  });

  it("stops reading at the ceiling instead of buffering the whole body", async () => {
    const { request, pulled } = endlessBody();
    await expect(readLimitedBody(request)).resolves.toBeNull();
    // The read is abandoned within one chunk of the ceiling — a post-buffered
    // implementation would never return on an endless body at all.
    expect(pulled()).toBeLessThanOrEqual(PRESENTATION_BODY_LIMIT_BYTES + CHUNK);
  });

  it("answers an oversized body with PRESENTATION_TOO_LARGE, before any crypto", async () => {
    const { request } = endlessBody();
    const response = await POST(request);
    await expect(response.json()).resolves.toEqual({
      verified: false,
      reason: "PRESENTATION_TOO_LARGE",
    });
  });
});

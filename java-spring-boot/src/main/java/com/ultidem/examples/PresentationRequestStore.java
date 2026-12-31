package com.ultidem.examples;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Pending presentation requests ({@code "v": 2}), keyed by
 * their single-use nonce.
 *
 * <p>One entry per sign-in attempt, taken (removed) exactly once at
 * verification — that single removal is what makes a replay find nothing.
 * The stored copy is what the verifier hashes: every proof is bound to
 * the One digest ({@code SHA-512 ‖ SHA3-512}) of the canonical JSON of the
 * request, recomputed from THIS copy,
 * never from anything the page sends.
 *
 * In-memory store for this demonstration. Production uses a shared store with rate limits.
 */
@Component
public class PresentationRequestStore {

  private static final long TTL_SECONDS = 300;
  private final SecureRandom random = new SecureRandom();
  private final LinkedHashMap<String, Entry> entries = new LinkedHashMap<>();

  private record Entry(Map<String, Object> request, long expiresAt) {}

  /** A ≥128-bit, printable-ASCII, single-use nonce (43 chars base64url). */
  String mintNonce() {
    byte[] bytes = new byte[32];
    random.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /** The presentation request wire version minted here. */
  static final int PRESENTATION_VERSION = 2;

  /**
   * Build and remember a request for {@code origin}. {@code client} is this
   * app's client binding ({@link ClientBindingCache#client()});
   * {@code credentials} the request entries to ask for (fact IDs + slot
   * names, from the sidecar's {@code POST /entries}); {@code identity:core} is
   * implied and must not be listed.
   */
  public synchronized Map<String, Object> mint(String origin, Map<String, Object> client,
      List<Map<String, Object>> credentials) {
    sweep();
    // The global store holds 128 requests and evicts the oldest.
    // In production, add a rate limit per client.
    if (entries.size() >= 128) entries.remove(entries.keySet().iterator().next());
    var request = build(origin, client, credentials);
    entries.put((String) request.get("nonce"),
        new Entry(request, Instant.now().getEpochSecond() + TTL_SECONDS));
    return request;
  }

  // Age requests are stored only in the signed-in session.
  Map<String, Object> build(String origin, Map<String, Object> client,
      List<Map<String, Object>> credentials) {
    Map<String, Object> request = new LinkedHashMap<>();
    request.put("v", PRESENTATION_VERSION);
    request.put("origin", origin);
    request.put("client", client);
    request.put("nonce", mintNonce());
    request.put("credentials", credentials);
    return request;
  }

  /**
   * Return the stored request for {@code nonce} and forget it; {@code null} if
   * unknown, already used, or expired.
   */
  public synchronized Map<String, Object> take(String nonce) {
    if (nonce == null || nonce.isEmpty()) {
      return null;
    }
    Entry entry = entries.remove(nonce);
    if (entry == null || entry.expiresAt() < Instant.now().getEpochSecond()) {
      return null;
    }
    return entry.request();
  }

  private void sweep() {
    long now = Instant.now().getEpochSecond();
    entries.entrySet().removeIf(e -> e.getValue().expiresAt() < now);
  }
}

package com.ultidem.examples;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/**
 * {@link ClientBindingCache#check}: the binding is decoded (the extension and
 * the verifier check its signature) to read {@code exp} and to catch a
 * misconfigured issuer before the extension refuses the request.
 */
class ClientBindingCacheTest {

  private static String part(String json) {
    return Base64.getUrlEncoder().withoutPadding()
        .encodeToString(json.getBytes(StandardCharsets.UTF_8));
  }

  private static String binding(String payload) {
    return part("{\"alg\":\"ML-DSA-87\",\"typ\":\"ultidem-client-binding+jwt\"}") + "." + part(payload) + ".c2ln";
  }

  @Test
  void readsExp() {
    String jws = binding("{\"iss\":\"https://oauth.ultidem.com\",\"sub\":\"cli_a\","
        + "\"origins\":[\"http://localhost:4004\"],\"iat\":1,\"exp\":1767225599}");
    assertEquals(1767225599L, ClientBindingCache.check(jws, "https://oauth.ultidem.com", "cli_a"));
  }

  @Test
  void issuerMismatchNamesTheSetting() {
    String jws = binding("{\"iss\":\"https://oauth.dev.ultidem.com\",\"sub\":\"cli_a\",\"iat\":1,\"exp\":2}");
    SignInUnavailable e = assertThrows(SignInUnavailable.class,
        () -> ClientBindingCache.check(jws, "https://oauth.ultidem.com", "cli_a"));
    assertEquals("client_binding_unavailable", e.code());
    assertTrue(e.getMessage().contains("ULTIDEM_ISSUER_URI"));
  }

  @Test
  void rejectsAnotherClientOrGarbage() {
    String other = binding("{\"iss\":\"https://oauth.ultidem.com\",\"sub\":\"cli_b\",\"iat\":1,\"exp\":2}");
    assertThrows(SignInUnavailable.class,
        () -> ClientBindingCache.check(other, "https://oauth.ultidem.com", "cli_a"));
    assertThrows(SignInUnavailable.class,
        () -> ClientBindingCache.check("not-a-jws", "https://oauth.ultidem.com", "cli_a"));
    assertThrows(SignInUnavailable.class,
        () -> ClientBindingCache.check(null, "https://oauth.ultidem.com", "cli_a"));
  }
}

package com.ultidem.examples;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * The id_token goes to the sidecar's /token: its verdict decides, and
 * anything it does not confirm (a refusal such as an ES256 token, or no
 * answer) fails closed.
 */
class SidecarIdTokenDecoderTest {

  private HttpServer sidecar;
  private final AtomicReference<String> answer = new AtomicReference<>();
  private final AtomicReference<String> sent = new AtomicReference<>();

  private static String part(String json) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
  }

  private static final String TOKEN =
      part("{\"alg\":\"ML-DSA-87\",\"typ\":\"JWT\",\"kid\":\"k\"}") + "." + part("{}") + ".c2ln";

  @BeforeEach
  void start() throws Exception {
    sidecar = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    sidecar.createContext("/token", exchange -> {
      sent.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
      byte[] body = answer.get().getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body);
      exchange.close();
    });
    sidecar.start();
  }

  @AfterEach
  void stop() {
    sidecar.stop(0);
  }

  private SidecarIdTokenDecoder decoder() {
    return new SidecarIdTokenDecoder("http://127.0.0.1:" + sidecar.getAddress().getPort() + "/", "cli");
  }

  @Test
  void verifiedTokenBecomesAJwt() {
    answer.set("{\"ok\":true,\"claims\":{\"iss\":\"https://idp\",\"sub\":\"nym_x\",\"aud\":\"cli\",\"iat\":1,\"exp\":2,\"nonce\":\"n\"}}");
    Jwt jwt = decoder().decode(TOKEN);
    assertEquals("nym_x", jwt.getSubject());
    assertEquals(Instant.ofEpochSecond(2), jwt.getExpiresAt());
    assertEquals("ML-DSA-87", jwt.getHeaders().get("alg"));
    assertTrue(sent.get().contains("\"audience\":\"cli\""));
  }

  @Test
  void sidecarRefusalIsRefused() {
    answer.set("{\"ok\":false,\"reason\":\"TOKEN_ALG_UNSUPPORTED\"}");
    BadJwtException refused = assertThrows(BadJwtException.class, () -> decoder().decode(TOKEN));
    assertTrue(refused.getMessage().contains("TOKEN_ALG_UNSUPPORTED"));
  }

  @Test
  void noSidecarFailsClosed() {
    SidecarIdTokenDecoder nowhere = new SidecarIdTokenDecoder("http://127.0.0.1:9", "cli");
    assertThrows(BadJwtException.class, () -> nowhere.decode(TOKEN));
  }
}

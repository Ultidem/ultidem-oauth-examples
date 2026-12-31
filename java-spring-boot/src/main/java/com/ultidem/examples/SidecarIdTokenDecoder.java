package com.ultidem.examples;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * Decodes Ultidem's id_tokens through the verifier sidecar.
 *
 * <p>Ultidem signs its tokens with ML-DSA-87 ({@code alg: "ML-DSA-87"}, keys
 * published as {@code kty: "AKP"} JWKs) and nothing classical beside
 * it, which Nimbus does not verify. The sidecar's {@code POST /token} checks
 * the signature against the IdP's JWKS with {@code @ultidem/sdk}, and the
 * issuer, this client as audience and expiry; anything it does not confirm is
 * refused, and so is an unreachable sidecar. Spring then checks the nonce
 * against this sign-in's, as it does for any OIDC provider.
 */
public final class SidecarIdTokenDecoder implements JwtDecoder {

  private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {};
  private final HttpClient http =
      HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build();
  private final String verifierUrl;
  private final String audience;

  public SidecarIdTokenDecoder(String verifierUrl, String audience) {
    this.verifierUrl = verifierUrl.replaceAll("/+$", "");
    this.audience = audience;
  }

  @Override
  public Jwt decode(String token) throws JwtException {
    Map<String, Object> verdict;
    try {
      String body = JsonMapper.shared().writeValueAsString(Map.of("token", token, "audience", audience, "typ", "JWT"));
      HttpResponse<String> response = http.send(
          HttpRequest.newBuilder(URI.create(verifierUrl + "/token"))
              .timeout(Duration.ofSeconds(10))
              .header("Content-Type", "application/json")
              .POST(HttpRequest.BodyPublishers.ofString(body))
              .build(),
          HttpResponse.BodyHandlers.ofString());
      if (response.statusCode() != 200) {
        throw new BadJwtException("id_token refused: VERIFIER_UNAVAILABLE");
      }
      verdict = JsonMapper.shared().readValue(response.body(), MAP);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new BadJwtException("id_token refused: VERIFIER_UNAVAILABLE", e);
    } catch (java.io.IOException | JacksonException e) {
      throw new BadJwtException("id_token refused: VERIFIER_UNAVAILABLE", e);
    }
    if (!Boolean.TRUE.equals(verdict.get("ok")) || !(verdict.get("claims") instanceof Map<?, ?>)) {
      throw new BadJwtException("id_token refused: " + verdict.getOrDefault("reason", "TOKEN_SIGNATURE_INVALID"));
    }
    @SuppressWarnings("unchecked")
    Map<String, Object> claims = new LinkedHashMap<>((Map<String, Object>) verdict.get("claims"));
    return toJwt(token, claims);
  }

  /** A Spring {@link Jwt} of a token the sidecar verified; times become {@link Instant}s. */
  static Jwt toJwt(String token, Map<String, Object> claims) {
    for (String time : new String[] {"iat", "exp", "nbf", "auth_time"}) {
      if (claims.get(time) instanceof Number n) claims.put(time, Instant.ofEpochSecond(n.longValue()));
    }
    Map<String, Object> header;
    try {
      header = JsonMapper.shared().readValue(
          Base64.getUrlDecoder().decode(token.substring(0, token.indexOf('.'))), MAP);
    } catch (Exception e) {
      throw new BadJwtException("id_token header unreadable", e);
    }
    return Jwt.withTokenValue(token).headers(h -> h.putAll(header)).claims(c -> c.putAll(claims)).build();
  }
}

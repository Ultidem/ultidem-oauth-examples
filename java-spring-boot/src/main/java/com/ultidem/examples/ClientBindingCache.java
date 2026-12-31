package com.ultidem.examples;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * This app's client binding — the presentation request's {@code client}
 * member, {@code {issuer, id, binding}}.
 *
 * <p>Subjects are keyed on the OAuth CLIENT, not the origin, so the request
 * names the client, and the extension refuses a client whose binding — a JWS
 * the IdP signs listing the client's origins — does not list the page's
 * origin. Fetched from {@code {issuer}/api/oauth/client-binding} with the
 * client credentials (HTTP Basic, like the token endpoint) and cached until an
 * hour before it expires; a refresh that fails keeps serving the cached
 * binding while it is still valid. The signature is checked by the extension
 * and the verifier; here the payload is only decoded, to read {@code exp} and
 * to catch a misconfigured issuer at the first sign-in.
 */
@Component
public class ClientBindingCache {

  private static final JsonMapper JSON = JsonMapper.shared();

  private final String issuer;
  private final String clientId;
  private final String clientSecret;
  // HTTP/1.1: the JDK client's h2c upgrade breaks against a plain-http local IdP.
  private final HttpClient http = HttpClient.newBuilder()
      .version(HttpClient.Version.HTTP_1_1)
      .connectTimeout(Duration.ofSeconds(10))
      .build();

  private Map<String, Object> cached;
  private long expiresAt;

  @Autowired
  ClientBindingCache(
      @Value("${spring.security.oauth2.client.provider.ultidem.issuer-uri}") String issuer,
      @Value("${spring.security.oauth2.client.registration.ultidem.client-id}") String clientId,
      @Value("${spring.security.oauth2.client.registration.ultidem.client-secret}") String clientSecret) {
    this.issuer = issuer.replaceAll("/+$", "");
    this.clientId = clientId;
    this.clientSecret = clientSecret;
  }

  /** {@code {issuer, id, binding}}; throws {@link SignInUnavailable}. */
  public synchronized Map<String, Object> client() {
    long now = Instant.now().getEpochSecond();
    if (cached != null && expiresAt - 3600 > now) {
      return cached;
    }
    try {
      String binding = fetch();
      long exp = check(binding, issuer, clientId);
      Map<String, Object> client = new LinkedHashMap<>();
      client.put("issuer", issuer);
      client.put("id", clientId);
      client.put("binding", binding);
      cached = client;
      expiresAt = exp;
      return client;
    } catch (SignInUnavailable e) {
      if (cached != null && expiresAt - 60 > now) {
        return cached;
      }
      throw e;
    }
  }

  private String fetch() {
    String basic = Base64.getEncoder().encodeToString(
        (clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
    try {
      HttpResponse<String> response = http.send(
          HttpRequest.newBuilder(URI.create(issuer + "/api/oauth/client-binding"))
              .timeout(Duration.ofSeconds(10))
              .header("Accept", "application/json")
              .header("Authorization", "Basic " + basic)
              .GET().build(),
          HttpResponse.BodyHandlers.ofString());
      if (response.statusCode() != 200) {
        throw new SignInUnavailable("client_binding_unavailable",
            "client binding fetch failed: HTTP " + response.statusCode());
      }
      return JSON.readTree(response.body()).path("binding").asString(null);
    } catch (SignInUnavailable e) {
      throw e;
    } catch (Exception e) {
      if (e instanceof InterruptedException) {
        Thread.currentThread().interrupt();
      }
      throw new SignInUnavailable("client_binding_unavailable", "client binding fetch failed: " + e);
    }
  }

  /**
   * Decode (not verify) a binding and return its {@code exp}: it must be a
   * three-part JWS for {@code clientId}, issued by {@code issuer}.
   */
  static long check(String binding, String issuer, String clientId) {
    String[] parts = binding == null ? new String[0] : binding.split("\\.", -1);
    JsonNode payload = null;
    if (parts.length == 3) {
      try {
        payload = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
      } catch (Exception e) {
        payload = null;
      }
    }
    if (payload == null || !clientId.equals(payload.path("sub").asString(null))
        || !payload.path("exp").canConvertToLong() || !payload.path("exp").isIntegralNumber()) {
      throw new SignInUnavailable("client_binding_unavailable", "client binding invalid");
    }
    String iss = payload.path("iss").asString(null);
    if (!issuer.equals(iss)) {
      throw new SignInUnavailable("client_binding_unavailable",
          "client binding names issuer " + iss + ", expected " + issuer + " — check ULTIDEM_ISSUER_URI");
    }
    return payload.path("exp").asLong();
  }
}

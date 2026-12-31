package com.ultidem.examples;

import jakarta.servlet.http.HttpServletRequest;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The second sign-in path this example demonstrates: direct browser-extension
 * sign-in, with local verification and no redirect.
 *
 * <p>A sign-in is an anonymous-credential PRESENTATION: the user's extension
 * proves, in zero knowledge, that it holds credentials Ultidem issued, bound
 * to this site's origin, to a server-minted single-use nonce and to the exact
 * request, and discloses only what the request asked for. The subject this
 * site receives is the user's pseudonym for this app's OAuth CLIENT
 * ({@code sub = "nym_…"}) — the same value the OAuth redirect flow yields,
 * different for each registered client.
 *
 * <p>What is this controller's job (the relying party's): mint the request
 * ({@code "v": 2}) — this site's origin, its client binding
 * ({@link ClientBindingCache}), a fresh nonce and the request entries for the
 * facts it asks for — and keep its OWN copy
 * ({@link PresentationRequestStore}); consume that copy
 * exactly once when the presentation comes back; hand
 * {@code (request, presentation, origin)} to the verifier and key the session
 * on the {@code sub} it returns.
 *
 * The local sidecar uses the Node SDK for both steps. POST /entries maps
 * fact names to signed slots. POST /verify checks the proofs against the
 * saved request and trusted issuer keys. Keep the sidecar private.
 * Require JSON and tie each nonce to its requesting browser.
 */
@RestController
public class PresentationController {

  /**
   * What the direct sign-in asks for beyond the (implicit) identity credential.
   * {@code identity:core} is always proven and never listed. Facts are named
   * by their published definition's {@code name} and value names; the
   * sidecar's {@code POST /entries} turns them into the wire form (fact IDs +
   * slot names). {@code disclose: []} would prove a verified email exists
   * without learning it; {@code maxAgeDays} also discloses the month the
   * address was verified and bounds its age. An age threshold is
   * {@code {"fact":"age","disclose":["over_18"]}}, a citizenship
   * {@code {"fact":"citizen_gb","disclose":["citizen"]}}.
   */
  static final List<Map<String, Object>> SIGN_IN_FACTS = List.of(
      Map.of("fact", "email", "disclose", List.of("email"), "maxAgeDays", 365));

  /** Wire-contract ceiling for a presentation body (64 KB) plus envelope slack. */
  static final int PRESENTATION_BODY_LIMIT = 80 * 1024;

  private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "::1");

  private final PresentationRequestStore requests;
  private final ClientBindingCache bindings;
  private final JsonMapper json = JsonMapper.shared();
  /** This app's canonical site origin — the origin bound to each proof. */
  private final String origin;
  /** The verifier sidecar's base URL (loopback / compose-internal only). */
  private final String verifierUrl;

  // HTTP/1.1 (the JDK client's h2c upgrade breaks against a plain-http local
  // service) and swallow 4xx/5xx so an error body degrades to a reason code
  // instead of throwing.
  private final RestClient http = RestClient.builder()
      .requestFactory(new JdkClientHttpRequestFactory(
          HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()))
      .defaultStatusHandler(status -> status.isError(), (request, response) -> { })
      .build();

  PresentationController(
      PresentationRequestStore requests,
      ClientBindingCache bindings,
      @Value("${app.origin}") String appBaseUrl,
      @Value("${app.verifier-url}") String verifierUrl) {
    this.requests = requests;
    this.bindings = bindings;
    this.origin = canonicalOrigin(appBaseUrl);
    this.verifierUrl = verifierUrl.replaceAll("/+$", "");
  }

  /**
   * {@code scheme://host[:port]}, lowercased, no path, no credentials — the
   * origin each proof is bound to. Must byte-match the page's
   * {@code window.location.origin}.
   *
   * <p>{@code https}, or {@code http} ONLY for loopback ({@code localhost},
   * {@code 127.0.0.1}, {@code [::1]}) and {@code *.onion}: the same rule as the
   * SDK's {@code canonicalOrigin} and the IdP's origin policy.
   * Ultidem mints no pseudonym for {@code http://app.example.com}, so a site
   * configured that way fails HERE — this runs from the constructor, so the
   * application refuses to start — rather than at its users' first sign-in.
   */
  static String canonicalOrigin(String baseUrl) {
    try {
      URI uri = new URI(baseUrl);
      String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
      if ((!scheme.equals("http") && !scheme.equals("https")) || uri.getHost() == null
          || uri.getUserInfo() != null) {
        throw new IllegalArgumentException("APP_BASE_URL is not an origin: " + baseUrl);
      }
      // URI keeps the brackets on an IPv6 literal, which is what an origin
      // wants; compare the bare form against the loopback set.
      String host = uri.getHost().toLowerCase(Locale.ROOT);
      String bare = host.startsWith("[") && host.endsWith("]")
          ? host.substring(1, host.length() - 1) : host;
      if (scheme.equals("http") && !LOOPBACK_HOSTS.contains(bare) && !host.endsWith(".onion")) {
        throw new IllegalArgumentException(
            "APP_BASE_URL must be https; http is accepted only for loopback and .onion: " + baseUrl);
      }
      int port = uri.getPort();
      int defaultPort = scheme.equals("http") ? 80 : 443;
      String origin = scheme + "://" + host;
      return port == -1 || port == defaultPort ? origin : origin + ":" + port;
    } catch (URISyntaxException e) {
      throw new IllegalArgumentException("APP_BASE_URL is not an origin: " + baseUrl, e);
    }
  }

  /**
   * Read a request body, stopping at the first byte past {@code limit} and
   * returning {@code null} then.
   *
   * <p>The ceiling has to be enforced on the bytes actually READ.
   * {@code Content-Length} is attacker-authored and a chunked body has none, so
   * trusting the header bounds nothing; and letting Spring bind
   * {@code @RequestBody byte[]} has already spent the memory the ceiling exists
   * to protect by the time you could measure it. This is the
   * {@code io.LimitReader} contract from the Go example.
   */
  static byte[] readLimited(InputStream in, int limit) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buffer = new byte[8192];
    while (out.size() <= limit) {
      // Never ask for more than the unused budget plus the one byte whose
      // arrival proves the body is over the limit.
      int want = Math.min(buffer.length, limit - out.size() + 1);
      int read = in.read(buffer, 0, want);
      if (read < 0) {
        return out.toByteArray();
      }
      out.write(buffer, 0, read);
    }
    return null;
  }

  /**
   * Mint a v2 request — this site's canonical origin, this app's client
   * binding (fetched from the IdP with the client credentials, cached), a
   * fresh single-use nonce, and the request entries for {@link #SIGN_IN_FACTS}
   * (from the sidecar's {@code POST /entries}) — and remember it. Minted
   * SERVER-side: a page-built request would prove nothing, since the point is
   * that this server knows it asked for this sign-in. 503 when the binding or
   * the fact definitions are unavailable.
   */
  @PostMapping(value = "/signin/request", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
  public ResponseEntity<Map<String, Object>> request(HttpServletRequest http) throws IOException {
    byte[] input = readLimited(http.getInputStream(), PRESENTATION_BODY_LIMIT);
    try {
      if (input == null || !json.readTree(input).isObject())
        return ResponseEntity.badRequest().build();
    } catch (JacksonException e) {
      return ResponseEntity.badRequest().build();
    }
    try {
      Map<String, Object> client = bindings.client();
      List<Map<String, Object>> credentials = requestEntries(SIGN_IN_FACTS);
      Map<String, Object> minted = requests.mint(origin, client, credentials);
      var cookie = org.springframework.http.ResponseCookie.from("presentation", (String) minted.get("nonce"))
          .path("/").maxAge(300).httpOnly(true).sameSite("Lax").secure(origin.startsWith("https:")).build();
      return ResponseEntity.ok().header("Set-Cookie", cookie.toString()).body(Map.of("request", minted));
    } catch (SignInUnavailable e) {
      System.out.println("presentation request not minted: " + e.getMessage());
      return ResponseEntity.status(503).body(Map.of("error", e.code()));
    }
  }

  Map<String, Object> buildAgeRequest(boolean low) {
    return requests.build(origin, bindings.client(), requestEntries(List.of(
        Map.of("fact", "age", "disclose", List.of("over_18"), "allowLowAge", low))));
  }

  /**
   * The {@code credentials} of a request, from fact names: POST
   * {@code /entries} to the sidecar, which resolves each name against the
   * published definitions (each rehashed to its ID). Throws
   * {@link SignInUnavailable} when the sidecar cannot answer or does not know
   * a fact.
   */
  @SuppressWarnings("unchecked")
  private List<Map<String, Object>> requestEntries(List<Map<String, Object>> facts) {
    if (facts.isEmpty()) {
      return List.of();
    }
    JsonNode result;
    try {
      ResponseEntity<JsonNode> response = http.post()
          .uri(verifierUrl + "/entries")
          .contentType(MediaType.APPLICATION_JSON)
          .body(Map.of("entries", facts))
          .retrieve()
          .toEntity(JsonNode.class);
      result = response.getStatusCode().isError() ? null : response.getBody();
    } catch (RuntimeException e) {
      result = null;
    }
    if (result == null) {
      throw new SignInUnavailable("fact_definitions_unavailable", "verifier sidecar unreachable");
    }
    if (!result.path("ok").asBoolean(false) || !result.path("credentials").isArray()) {
      String reason = result.path("reason").asString("");
      throw new SignInUnavailable("fact_definitions_unavailable",
          reason + " " + result.path("fact").asString(""), reason);
    }
    List<Map<String, Object>> entries = new ArrayList<>();
    for (JsonNode entry : result.path("credentials")) {
      entries.add(json.convertValue(entry, Map.class));
    }
    return entries;
  }

  /**
   * Take the stored request (consuming the nonce) and have the sidecar verify
   * the presentation against it. What comes back is this app's pseudonym
   * {@code sub} and the disclosed values (credentials named by fact, values
   * by value name) — a shared email can link accounts.
   */
  @PostMapping(value = "/signin/verify", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
  public ResponseEntity<Map<String, Object>> verify(HttpServletRequest http) {
    // The wire contract's 64 KB presentation ceiling plus envelope slack,
    // enforced on the bytes actually READ: the request stream is bounded, so an
    // oversized body stops the read rather than being buffered and measured
    // afterwards, and never reaches any cryptography.
    byte[] rawBody;
    try {
      rawBody = readLimited(http.getInputStream(), PRESENTATION_BODY_LIMIT);
    } catch (IOException e) {
      return ResponseEntity.badRequest().body(rejected("MALFORMED_PRESENTATION"));
    }
    if (rawBody == null) {
      return ResponseEntity.ok(rejected("PRESENTATION_TOO_LARGE"));
    }
    JsonNode body;
    try {
      body = json.readTree(rawBody);
    } catch (JacksonException e) {
      return ResponseEntity.badRequest().body(rejected("MALFORMED_PRESENTATION"));
    }

    if (body == null || !body.isObject()) return ResponseEntity.badRequest().build();
    var cookie = org.springframework.web.util.WebUtils.getCookie(http, "presentation");
    if (cookie == null || !cookie.getValue().equals(body.path("nonce").asString(null)))
      return ResponseEntity.ok(rejected("NONCE_UNKNOWN_OR_REPLAYED"));
    Map<String, Object> request = requests.take(body.path("nonce").asString(null));
    if (request == null) {
      return ResponseEntity.ok(rejected("NONCE_UNKNOWN_OR_REPLAYED"));
    }

    JsonNode result = verifyWithSidecar(request, body.path("presentation"));
    if (result == null || !result.path("ok").asBoolean(false)
        || !result.path("sub").isString()) {
      // Stable SDK reason codes — fine to log; keep the user-facing message
      // generic.
      String reason = result == null ? "VERIFIER_UNAVAILABLE"
          : result.path("reason").asString("INVALID_PROOF");
      System.out.println("direct sign-in rejected: " + reason);
      return ResponseEntity.ok(rejected(reason));
    }

    String sub = result.path("sub").asString();
    // Each credential carries its definition's `name` and `label`, and its
    // disclosed values keyed by value name (`email`, `over_18`). `email` is
    // the sidecar's shortcut for the `email` fact's value, or null.
    List<Map<String, Object>> credentials = new ArrayList<>();
    for (JsonNode c : result.path("credentials")) {
      credentials.add(json.convertValue(c, Map.class));
    }
    String email = result.path("email").isString() ? result.path("email").asString() : null;
    // `omitted` lists requested entries (each as its accept-set of fact IDs)
    // the user declined or does not hold — indistinguishable by design.
    // Sign-in never depends on them, but anything that DOES (an email-gated
    // feature, an age gate) must check this list (or `credentials`) before
    // proceeding. `ok` alone is not "everything was proven".
    List<Object> omitted = new ArrayList<>();
    for (JsonNode entry : result.path("omitted")) {
      omitted.add(json.convertValue(entry, Object.class));
    }

    System.out.println("======= Sign in with One, direct (presentation) =======");
    System.out.println("sub          : " + sub);
    if ("1".equals(System.getenv("DEBUG_CLAIMS"))) System.out.println(credentials);

    // This IS a sign-in: an app would mint its session here, keyed on `sub`.
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("verified", true);
    out.put("sub", sub);
    out.put("email", email);
    out.put("credentials", credentials);
    out.put("omitted", omitted);
    return ResponseEntity.ok(out);
  }

  /**
   * POST {@code {request, presentation, origin}} to the sidecar, which runs
   * {@code @ultidem/sdk}'s {@code verifySignInPresentation}. Returns its JSON
   * verdict, or {@code null} on any transport failure — fail closed, never
   * accept a sign-in the verifier did not confirm.
   */
  JsonNode verifyWithSidecar(Map<String, Object> request, JsonNode presentation) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("request", request);
    body.put("presentation", presentation);
    body.put("origin", origin);
    try {
      ResponseEntity<JsonNode> response = http.post()
          .uri(verifierUrl + "/verify")
          .contentType(MediaType.APPLICATION_JSON)
          .body(body)
          .retrieve()
          .toEntity(JsonNode.class);
      if (response.getStatusCode().isError()) {
        return null;
      }
      return response.getBody();
    } catch (RuntimeException e) {
      return null;
    }
  }

  private static Map<String, Object> rejected(String reason) {
    return Map.of("verified", false, "reason", reason);
  }
}

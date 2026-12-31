package com.ultidem.examples;

import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.oidc.authentication.OidcAuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationExchange;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.BooleanNode;

@RestController
class AgeController {
  private final PresentationController presentations;
  private final ClientRegistration client;
  private final DefaultOAuth2AuthorizationRequestResolver resolver;
  private final OidcAuthorizationCodeAuthenticationProvider provider;
  private final JsonMapper json = JsonMapper.shared();

  AgeController(PresentationController presentations, ClientRegistrationRepository clients,
      JwtDecoderFactory<ClientRegistration> decoders) {
    this.presentations = presentations;
    client = clients.findByRegistrationId("ultidem");
    resolver = new DefaultOAuth2AuthorizationRequestResolver(clients, "/age");
    resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
    // Use Spring's exchange, state and nonce checks without loading UserInfo
    // or installing the resulting Authentication in the security context.
    provider = new OidcAuthorizationCodeAuthenticationProvider(
        new RestClientAuthorizationCodeTokenResponseClient(),
        request -> new DefaultOidcUser(List.of(), request.getIdToken()));
    provider.setJwtDecoderFactory(decoders);
  }

  private static AgeSession age(HttpSession session) {
    // Spring rotates the session ID on login and invalidates it on logout.
    synchronized (session) {
      String key = "age." + session.getId();
      if (session.getAttribute(key) instanceof AgeSession age) return age;
      var age = new AgeSession();
      session.setAttribute(key, age);
      return age;
    }
  }

  @GetMapping("/age")
  void start(HttpServletRequest http, HttpServletResponse response) throws IOException {
    boolean low = "1".equals(http.getParameter("allowLowAge"));
    var group = json.createObjectNode();
    var verification = group.putObject("verification").putNull("trust_framework");
    if (low) verification.putObject("assurance_level").putArray("values")
        .add("low").add("substantial").add("high");
    group.putObject("claims").putNull("age_over_18");
    String claims = json.writeValueAsString(Map.of("id_token", Map.of("verified_claims", group)));
    var base = resolver.resolve(http, "ultidem");
    var request = OAuth2AuthorizationRequest.from(base)
        .state("age." + base.getState()).scopes(Set.of("openid"))
        .additionalParameters(params -> {
          params.put("prompt", "consent");
          params.put("claims", claims);
        }).build();
    age(http.getSession()).start(request, low);
    response.sendRedirect(request.getAuthorizationRequestUri());
  }

  Filter ageFilter() {
    return (request, response, chain) -> {
      var http = (HttpServletRequest) request;
      String path = http.getRequestURI();
      String state = "/login/oauth2/code/ultidem".equals(path) ? http.getParameter("state") : null;
      boolean callback = state != null && state.startsWith("age.");
      if (!callback && !path.equals("/age") && !path.startsWith("/age/")) {
        chain.doFilter(request, response);
        return;
      }
      var out = (HttpServletResponse) response;
      var auth = SecurityContextHolder.getContext().getAuthentication();
      if (auth == null || !(auth.getPrincipal() instanceof OidcUser user)) {
        out.setStatus(401);
        return;
      }
      if (callback) {
        callback(http, age(http.getSession()), user.getSubject(), state);
        out.sendRedirect("/profile");
      } else {
        chain.doFilter(request, response);
      }
    };
  }

  private void callback(HttpServletRequest http, AgeSession age, String sub, String state) {
    var pending = age.takeState(state);
    if (pending == null || http.getParameter("error") != null) {
      age.error(pending != null && "access_denied".equals(http.getParameter("error"))
          ? "DECLINED" : "REQUEST_EXPIRED");
      return;
    }
    try {
      var response = OAuth2AuthorizationResponse.success(http.getParameter("code"))
          .state(state).redirectUri(pending.request().getRedirectUri()).build();
      var exchange = new OAuth2AuthorizationExchange(pending.request(), response);
      var checked = provider.authenticate(new OAuth2LoginAuthenticationToken(client, exchange));
      var token = ((OidcUser) checked.getPrincipal()).getIdToken();
      if (!sub.equals(token.getSubject())) age.error("SUBJECT_NOT_SIGNED_IN_USER");
      else age.save(AgeSession.strongest(json.valueToTree(token.getClaims().get("verified_claims"))),
          token.getExpiresAt().getEpochSecond(), pending.low(), "");
    } catch (RuntimeException ignored) {
      age.error("REQUEST_EXPIRED");
    }
  }

  @GetMapping("/age/result")
  AgeSession.Result result(HttpSession session) {
    return age(session).result();
  }

  @PostMapping(value = {"/age/request", "/age/verify"}, consumes = "application/json")
  ResponseEntity<?> direct(HttpServletRequest http, @AuthenticationPrincipal OidcUser user) throws IOException {
    var age = age(http.getSession());
    byte[] raw = PresentationController.readLimited(http.getInputStream(), PresentationController.PRESENTATION_BODY_LIMIT);
    try {
      if (raw == null) return ResponseEntity.badRequest().build();
      var body = json.readTree(raw);
      if (!body.isObject()) return ResponseEntity.badRequest().build();
      if (http.getRequestURI().equals("/age/request")) {
        boolean low = body.path("allowLowAge").equals(BooleanNode.TRUE);
        var request = presentations.buildAgeRequest(low);
        age.start(request, low);
        return ResponseEntity.ok(Map.of("request", request));
      }
      var saved = age.takeNonce(body.path("nonce").asString(""));
      if (saved == null) return ResponseEntity.ok(Map.of("reason", "NONCE_UNKNOWN_OR_REPLAYED"));
      var verdict = presentations.verifyWithSidecar(saved.request(), body.get("presentation"));
      if (verdict == null) return ResponseEntity.status(503).body(Map.of("reason", "SERVICE_UNAVAILABLE"));
      return ResponseEntity.ok(age.accept(user.getSubject(), saved, verdict));
    } catch (JacksonException e) {
      return ResponseEntity.badRequest().build();
    } catch (SignInUnavailable e) {
      if ("UNKNOWN_FACT".equals(e.reason)) return ResponseEntity.ok(Map.of("reason", "no_checks_available"));
      return ResponseEntity.status(503).body(Map.of("reason", "SERVICE_UNAVAILABLE"));
    }
  }
}

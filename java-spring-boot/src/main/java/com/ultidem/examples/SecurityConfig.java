package com.ultidem.examples;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

@Configuration
@EnableWebSecurity
public class SecurityConfig {
  @Bean
  WebServerFactoryCustomizer<TomcatServletWebServerFactory> sessionCookies(
      @Value("${app.origin}") String origin) {
    return factory -> factory.addInitializers(context ->
        context.getSessionCookieConfig().setSecure(origin.startsWith("https:")));
  }

  // Spring's generated login page can render the authentication exception.
  static final AuthenticationFailureHandler SIGN_IN_FAILURE = (request, response, failure) -> {
    response.setStatus(400);
    response.setContentType("text/plain;charset=UTF-8");
    response.getWriter().write("Sign-in failed");
  };

  @Bean
  SecurityFilterChain filterChain(
      HttpSecurity http, ClientRegistrationRepository clients, AgeController age) throws Exception {
    // Ultidem REQUIRES PKCE on every authorization-code flow, including
    // confidential clients. Spring only adds PKCE for public clients by
    // default, so opt in explicitly.
    DefaultOAuth2AuthorizationRequestResolver resolver =
        new DefaultOAuth2AuthorizationRequestResolver(
            clients, "/oauth2/authorization");
    resolver.setAuthorizationRequestCustomizer(
        OAuth2AuthorizationRequestCustomizers.withPkce());

    var users = new OidcUserService();
    http
        .addFilterBefore(age.ageFilter(), OAuth2LoginAuthenticationFilter.class)
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/", "/error", "/signin/**", "/extension-signin.js", "/one-signin-inline.js", "/one-signin.css", "/age.js")
            .permitAll()
            .anyRequest().authenticated())
        .sessionManagement(session -> session.sessionFixation(fixation -> fixation.changeSessionId()))
        // The controller requires JSON and the browser cookie issued at mint.
        .csrf(csrf -> csrf.ignoringRequestMatchers("/signin/**", "/age/request", "/age/verify"))
        // "Sign in with One" is just Spring's standard oauth2Login;
        // the login entry point is /oauth2/authorization/ultidem.
        .oauth2Login(login -> login
            .authorizationEndpoint(authz -> authz.authorizationRequestResolver(resolver))
            .userInfoEndpoint(endpoint -> endpoint.oidcUserService(request -> loadUser(users, request)))
            .failureHandler(SIGN_IN_FAILURE)
            .defaultSuccessUrl("/profile", true))
        // Ultidem is sessionless — logout only clears this app's session.
        .logout(logout -> logout.logoutSuccessUrl("/"));
    return http.build();
  }

  static OidcUser loadUser(OidcUserService users, OidcUserRequest request) {
    try {
      var user = users.loadUser(request);
      var info = user.getUserInfo();
      if (info != null && info.getClaims().get("sub") instanceof String sub
          && !sub.isEmpty() && sub.equals(request.getIdToken().getSubject())) {
        return user;
      }
    } catch (RuntimeException ignored) {
      // Spring can include the response body in both the description and cause.
    }
    throw new OAuth2AuthenticationException("invalid_user_info_response");
  }

  /**
   * Ultidem signs id_tokens with ML-DSA-87, which Spring's Nimbus
   * decoder does not verify. The id_token is handed to the verifier sidecar
   * instead ({@link SidecarIdTokenDecoder}); there is no ES256 or RS256
   * fallback.
   */
  @Bean
  JwtDecoderFactory<ClientRegistration> idTokenDecoderFactory(
      @Value("${app.verifier-url}") String verifierUrl) {
    return registration -> new SidecarIdTokenDecoder(verifierUrl, registration.getClientId());
  }
}

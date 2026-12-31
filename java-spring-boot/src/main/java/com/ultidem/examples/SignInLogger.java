package com.ultidem.examples;

import java.util.Map;
import org.springframework.context.ApplicationListener;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Component;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** Only log claims with explicit local debugging enabled. */
@Component
public class SignInLogger implements ApplicationListener<AuthenticationSuccessEvent> {

  private final JsonMapper json = JsonMapper.builder()
      .enable(SerializationFeature.INDENT_OUTPUT)
      .build();

  @Override
  public void onApplicationEvent(AuthenticationSuccessEvent event) {
    if (!(event.getAuthentication().getPrincipal() instanceof OidcUser user)) {
      return;
    }
    Map<String, Object> claims = user.getClaims();
    System.out.println("================ Sign in with One ================");
    System.out.println("sub          : " + user.getSubject());
    if (!"1".equals(System.getenv("DEBUG_CLAIMS"))) return;
    System.out.println("name         : " + Names.display(claims));
    System.out.println("given_name   : " + shown(claims.get("given_name")));
    System.out.println("family_name  : " + shown(claims.get("family_name")));
    // An email claim is only ever released from a valid email-credential proof, so
    // its presence is the verification; there is no email_verified flag.
    System.out.println("email        : " + shown(claims.get("email")));
    System.out.println("--- full ID token claims ---");
    System.out.println(toJson(user.getIdToken().getClaims()));
    if (user.getUserInfo() != null) {
      System.out.println("--- userinfo response ---");
      System.out.println(toJson(user.getUserInfo().getClaims()));
    }
    System.out.println("=================================================");
  }

  private static String shown(Object value) {
    return value != null ? value.toString() : "(not shared)";
  }

  private String toJson(Map<String, Object> claims) {
    try {
      return json.writeValueAsString(claims);
    } catch (Exception e) {
      return claims.toString();
    }
  }
}

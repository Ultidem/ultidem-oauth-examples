package com.ultidem.examples;

import java.net.URI;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

@RestController
public class ProfileController {

  private final JsonMapper json = JsonMapper.builder()
      .enable(SerializationFeature.INDENT_OUTPUT)
      .build();

  // The provider's origin, for the button's Inline mode (one-signin-inline.js):
  // the sign-in page in the frame is obeyed only when it comes from here.
  private final String issuerOrigin;

  public ProfileController(
      @Value("${spring.security.oauth2.client.provider.ultidem.issuer-uri}") String issuer) {
    URI uri = URI.create(issuer);
    this.issuerOrigin = uri.getScheme() + "://" + uri.getAuthority();
  }

  @GetMapping(value = "/", produces = "text/html")
  public String home() {
    return page("""
        <h1>One + Spring Boot</h1>
        <p data-one-signin issuer="%s"><a class="one-signin" href="/oauth2/authorization/ultidem"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a>
        (standard OIDC redirect)</p>
        <hr>
        <h2>Or: sign in directly with the browser extension</h2>
        <p>No redirect. This server mints a presentation request with a
        single-use nonce; the One extension answers with zero-knowledge
        proofs over the credentials it holds, bound to this origin and that
        request; the verifier sidecar checks them offline. The <code>sub</code>
        is the user's pseudonym for this app — the same one the OAuth flow
        yields, and other apps receive different pseudonyms.</p>
        <button id="ext-signin">Sign in with the One extension</button>
        <p id="ext-status" role="status" aria-live="polite"></p>
        <div id="ext-result" aria-live="polite"></div>
        <script src="/extension-signin.js"></script>
        <script src="/one-signin-inline.js" defer></script>
        """.formatted(HtmlUtils.htmlEscape(issuerOrigin)));
  }

  @GetMapping(value = "/profile", produces = "text/html")
  @ResponseBody
  public String profile(@AuthenticationPrincipal OidcUser user, CsrfToken csrf) {
    String name = Names.display(user.getClaims());
    // An email claim is only ever released from a valid email-credential proof, so
    // its presence IS the verification; there is no email_verified flag. See
    // ../ACCOUNT-VERIFICATION.md.
    String email = "";
    if (user.getEmail() != null) {
      email = "&lt;" + HtmlUtils.htmlEscape(user.getEmail()) + "&gt; <span style=\"color:green\">(verified by credential)</span>";
    }
    String userinfo = user.getUserInfo() != null
        ? json.writeValueAsString(user.getUserInfo().getClaims())
        : "(userinfo not fetched)";
    return page("""
        <h1>Signed in</h1>
        <p><strong>%s</strong> %s</p>
        <h2>ID token claims</h2>
        <pre>%s</pre>
        <h2>Userinfo</h2>
        <pre>%s</pre>
        <hr>
        <h2>Same subject, no redirect</h2>
        <p>Your OAuth <code>sub</code> is <code>%s</code>. Sign in again with
        the browser extension directly — a fresh presentation, verified
        offline, bound to this request — and watch
        the same <code>sub</code> come back. A match is also a live possession
        proof: the holder of this pseudonym is present right now (the step-up
        / recovery primitive).</p>
        <button id="ext-signin" data-oauth-sub="%s">Prove it's the same subject</button>
        <p id="ext-status" role="status" aria-live="polite"></p>
        <div id="ext-result" aria-live="polite"></div>
        <script src="/extension-signin.js"></script>
        <hr>
        <one-age></one-age><script src="/age.js"></script>
        <form method="post" action="/logout">
          <input type="hidden" name="%s" value="%s">
          <button type="submit">Log out</button>
        </form>
        """.formatted(
        HtmlUtils.htmlEscape(name),
        email,
        HtmlUtils.htmlEscape(json.writeValueAsString(user.getIdToken().getClaims())),
        HtmlUtils.htmlEscape(userinfo),
        HtmlUtils.htmlEscape(user.getSubject()),
        HtmlUtils.htmlEscape(user.getSubject()),
        csrf.getParameterName(),
        csrf.getToken()));
  }

  private static String page(String body) {
    return """
        <!doctype html><meta charset="utf-8"><title>One Spring Boot example</title><link rel="stylesheet" href="/one-signin.css">
        <body style="font-family: system-ui; max-width: 40rem; margin: 4rem auto;">
        %s
        </body>""".formatted(body);
  }
}

package com.ultidem.examples;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import static org.junit.jupiter.api.Assertions.*;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest(properties = {"ULTIDEM_CLIENT_ID=id", "ULTIDEM_CLIENT_SECRET=secret"})
class AgeControllerTest {
  private final JsonMapper json = JsonMapper.shared();

  @TestConfiguration
  static class Clients {
    @Bean
    ClientRegistrationRepository clients() {
      var client = ClientRegistration.withRegistrationId("ultidem").clientId("id").clientSecret("secret")
          .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
          .authorizationUri("https://one.example/authorize").tokenUri("https://one.example/token")
          .redirectUri("https://app.example/login/oauth2/code/ultidem").scope("openid", "email").build();
      return id -> client;
    }
  }

  @Test
  void signedInOnly(@Autowired WebApplicationContext context) throws Exception {
    var mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    for (var path : new String[] {"/age", "/age/result"}) {
      mvc.perform(get(path)).andExpect(status().isUnauthorized());
    }
    for (var path : new String[] {"/age/request", "/age/verify"}) {
      mvc.perform(post(path).contentType("application/json").content("{}")).andExpect(status().isUnauthorized());
    }
    mvc.perform(get("/age/result").with(oidcLogin())).andExpect(content().string("{\"proof\":null}"));
    mvc.perform(get("/login/oauth2/code/ultidem?state=age.spent&code=test").with(oidcLogin()))
        .andExpect(redirectedUrl("/profile"));
  }

  @Test
  void redirectKeepsSpringNonceAndPkce(@Autowired WebApplicationContext context) throws Exception {
    var mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    var out = mvc.perform(get("/age").with(oidcLogin())).andReturn().getResponse();
    var params = UriComponentsBuilder.fromUriString(out.getRedirectedUrl()).build(true).getQueryParams();
    assertEquals("openid", params.getFirst("scope"));
    assertEquals("S256", params.getFirst("code_challenge_method"));
    assertTrue(params.getFirst("state").startsWith("age."));
    assertNotNull(params.getFirst("nonce"));
    var claims = json.readTree(URLDecoder.decode(params.getFirst("claims"), StandardCharsets.UTF_8));
    assertTrue(claims.at("/id_token/verified_claims/claims/age_over_18").isNull());
  }

  @Test
  void onlyOneConsumerAndStrongestCompleteGroup() {
    var age = new AgeSession();
    age.start(Map.of("nonce", "single"), false);
    assertNull(age.takeNonce("other"));
    assertEquals(1, IntStream.range(0, 32).parallel().filter(i -> age.takeNonce("single") != null).count());
    assertEquals("{\"proof\":null}", json.writeValueAsString(age.result()));
    assertEquals("substantial", AgeSession.strongest(json.readTree("""
        [{"verification":{"assurance_level":"high"},"claims":{"age_over_18":1}},
         {"verification":{"assurance_level":"substantial"},"claims":{"age_over_18":true}},
         {"verification":{"assurance_level":"low"},"claims":{"age_over_18":true}}]
        """)));
    long exp = Instant.now().getEpochSecond() + 3600;
    assertNull(age.save("low", exp, false, "").proof());
    var proof = age.save("high", exp, false, "").proof();
    assertTrue(proof.exp() <= Instant.now().getEpochSecond() + 600);
    assertSame(proof, age.save("low", exp, true, "age").proof());
    assertSame(proof, age.error("REQUEST_EXPIRED").proof());
  }

  @Test
  void directUsesOnlyTheSavedRowAndNumericPredicate() {
    var age = new AgeSession();
    age.start(Map.of("nonce", "n", "credentials", List.of(Map.of("facts", List.of("id")))), true);
    var request = age.takeNonce("n");
    var verdict = json.readTree("""
        {"ok":true,"sub":"one","credentials":[{"fact":"id","name":"age_estimate",
        "disclosed":{"over_18":1},"assuranceLevel":"low","exp":2100000000}]}
        """);
    assertEquals("SUBJECT_NOT_SIGNED_IN_USER", age.accept("other", request, verdict).reason());
    var proof = age.accept("one", request, verdict).proof();
    assertEquals(", from an age estimate", proof.evidence());
    var wrong = json.readTree(verdict.toString().replace("\"id\"", "\"other\""));
    assertEquals("NOT_PROVEN_OPTIONAL", age.accept("one", request, wrong).reason());
    var bool = json.readTree(verdict.toString().replace("\"over_18\":1", "\"over_18\":true"));
    assertEquals("NOT_PROVEN_OPTIONAL", age.accept("one", request, bool).reason());
  }
}

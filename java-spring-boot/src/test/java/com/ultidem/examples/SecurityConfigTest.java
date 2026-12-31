package com.ultidem.examples;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

class SecurityConfigTest {
  @Test
  void userInfoFailureDoesNotCarryTheResponseOrCause() {
    var error = new OAuth2Error("invalid_user_info_response", "503 private@example.com", null);
    var service = new OidcUserService() {
      @Override
      public OidcUser loadUser(OidcUserRequest request) {
        throw new OAuth2AuthenticationException(error);
      }
    };

    var failure = assertThrows(OAuth2AuthenticationException.class,
        () -> SecurityConfig.loadUser(service, null));
    assertEquals("invalid_user_info_response", failure.getError().getErrorCode());
    assertNull(failure.getError().getDescription());
    assertNull(failure.getCause());
    assertFalse(String.valueOf(failure.getMessage()).contains("private@example.com"));
  }

  @Test
  void failurePageIgnoresExceptionText() throws Exception {
    var response = new MockHttpServletResponse();
    var error = new OAuth2Error("invalid_token", "private@example.com", null);
    SecurityConfig.SIGN_IN_FAILURE.onAuthenticationFailure(new MockHttpServletRequest(),
        response, new OAuth2AuthenticationException(error));
    assertEquals(400, response.getStatus());
    assertEquals("Sign-in failed", response.getContentAsString());
  }
}

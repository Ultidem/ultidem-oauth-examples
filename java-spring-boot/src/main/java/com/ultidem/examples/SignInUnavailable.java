package com.ultidem.examples;

/**
 * A presentation request could not be minted. {@link #code()} is the JSON
 * error to answer with a 503: {@code client_binding_unavailable} or
 * {@code fact_definitions_unavailable}. Never hand the page a request the
 * extension would refuse.
 */
public class SignInUnavailable extends RuntimeException {

  private final String code;
  final String reason;

  public SignInUnavailable(String code, String detail) {
    this(code, detail, "");
  }

  SignInUnavailable(String code, String detail, String reason) {
    super(detail == null || detail.isEmpty() ? code : code + ": " + detail);
    this.code = code;
    this.reason = reason;
  }

  public String code() {
    return code;
  }
}

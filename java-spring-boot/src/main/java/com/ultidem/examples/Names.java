package com.ultidem.examples;

import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;

/** The `name` claim is optional — compose it from given/family when absent. */
final class Names {

  private Names() {}

  static String display(Map<String, Object> claims) {
    Object name = claims.get("name");
    if (name != null && !name.toString().isBlank()) {
      return name.toString();
    }
    String composed = Stream.of(claims.get("given_name"), claims.get("family_name"))
        .filter(Objects::nonNull)
        .map(Object::toString)
        .filter(part -> !part.isBlank())
        .reduce((a, b) -> a + " " + b)
        .orElse("");
    return composed.isBlank() ? "(no name shared)" : composed;
  }
}

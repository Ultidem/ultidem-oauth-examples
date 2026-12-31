package com.ultidem.examples;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.BooleanNode;

// One object per signed-in session. Only consume and update under its lock.
final class AgeSession {
  record Pending<T>(T request, boolean low, Instant expires) {
    Pending(T request, boolean low) {
      this(request, low, Instant.now().plusSeconds(300));
    }
  }

  record Proof(String level, long exp, String evidence) {}
  record Result(Proof proof, @JsonInclude(JsonInclude.Include.NON_NULL) String reason) {}

  private Pending<OAuth2AuthorizationRequest> auth;
  private Pending<Map<String, Object>> direct;
  private Proof proof;
  private String reason;

  synchronized void start(OAuth2AuthorizationRequest request, boolean low) {
    auth = new Pending<>(request, low);
  }

  synchronized Pending<OAuth2AuthorizationRequest> takeState(String state) {
    if (auth == null || !auth.request.getState().equals(state)) return null;
    var saved = auth;
    auth = null;
    return saved.expires.isAfter(Instant.now()) ? saved : null;
  }

  synchronized void start(Map<String, Object> request, boolean low) {
    direct = new Pending<>(request, low);
  }

  synchronized Pending<Map<String, Object>> takeNonce(String nonce) {
    if (direct == null || !direct.request.get("nonce").equals(nonce)) return null;
    var saved = direct;
    direct = null;
    return saved.expires.isAfter(Instant.now()) ? saved : null;
  }

  synchronized Result result() {
    if (proof != null && proof.exp <= Instant.now().getEpochSecond()) proof = null;
    return new Result(proof, reason);
  }

  synchronized Result error(String code) {
    reason = code;
    return result();
  }

  private static final List<String> LEVELS = List.of("low", "substantial", "high");

  static String strongest(JsonNode groups) {
    String best = "";
    for (JsonNode group : groups.isArray() ? groups : List.of(groups)) {
      String level = group.path("verification").path("assurance_level").asString("");
      if (group.path("claims").path("age_over_18").equals(BooleanNode.TRUE)
          && LEVELS.indexOf(level) > LEVELS.indexOf(best)) best = level;
    }
    return best;
  }

  synchronized Result save(String level, long exp, boolean low, String fact) {
    long now = Instant.now().getEpochSecond();
    int rank = LEVELS.indexOf(level);
    if (rank < (low ? 0 : 1) || exp <= now) return error(low ? "NOT_PROVEN_OPTIONAL" : "NOT_PROVEN");
    reason = null;
    if (proof == null || proof.exp <= now || rank >= LEVELS.indexOf(proof.level)) {
      String evidence = rank > 0 ? ", from a passport or wallet licence" : switch (fact) {
        case "age_estimate" -> ", from an age estimate";
        case "age", "age_low" -> ", from a less certain document check";
        default -> ", from an estimate or a less certain document check (such as a physical licence)";
      };
      proof = new Proof(level, Math.min(exp, now + 600), evidence);
    }
    return result();
  }

  Result accept(String sub, Pending<Map<String, Object>> saved, JsonNode verdict) {
    if (!verdict.path("ok").equals(BooleanNode.TRUE)) return error(verdict.path("reason").asString("INVALID_PROOF"));
    if (!sub.equals(verdict.path("sub").asString(""))) return error("SUBJECT_NOT_SIGNED_IN_USER");
    if (saved.request.get("credentials") instanceof List<?> rows && rows.size() == 1
        && rows.getFirst() instanceof Map<?, ?> row && row.get("facts") instanceof List<?> facts) {
      for (var c : verdict.path("credentials")) {
        var answer = c.path("disclosed").path("over_18");
        String name = c.path("name").asString("");
        if (facts.contains(c.path("fact").asString("")) && answer.isNumber() && answer.asDouble() == 1
            && (name.equals("age") || saved.low && List.of("age_low", "age_estimate").contains(name))
            && c.path("exp").isNumber()) {
          return save(c.path("assuranceLevel").asString(""), c.path("exp").asLong(), saved.low, name);
        }
      }
    }
    return error(saved.low ? "NOT_PROVEN_OPTIONAL" : "NOT_PROVEN");
  }
}

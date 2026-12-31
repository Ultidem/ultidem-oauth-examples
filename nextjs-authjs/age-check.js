import { meetsAssuranceLevel } from "@ultidem/sdk/mrtd";

// One consent row. The holder tries each published fact in order, and
// every alternative must disclose the same threshold in the same slot.
export function ageEntry(facts, allowLowAge, disclose = ["over_18"]) {
  const entry = facts.entry("age", disclose);
  if (!entry || allowLowAge !== true) return entry;
  for (const name of ["age_low", "age_estimate"]) {
    const alternative = facts.entry(name, disclose);
    if (alternative?.disclose[0] !== entry.disclose[0]) return null;
    entry.facts.push(...alternative.facts);
  }
  return entry;
}

export function allowsWeakAge(entry, facts) {
  return entry.facts.some(id => facts.definition(id)?.name === "age_estimate");
}

export function acceptsAge(entry, facts, proof, predicate = "over_18") {
  // Only an expanded entry in the server's single-use request permits low.
  const allowsLow = allowsWeakAge(entry, facts);
  return !!proof && entry.facts.includes(proof.fact) && proof.disclosed[predicate] === 1 &&
    meetsAssuranceLevel(proof.assuranceLevel, allowsLow ? "low" : "substantial");
}

export function ageEvidence(level, fact) {
  if (meetsAssuranceLevel(level, "substantial")) return ", from a passport or wallet licence";
  if (level !== "low") return "";
  if (fact === "age_estimate") return ", from an age estimate";
  if (fact === "age" || fact === "age_low") return ", from a less certain document check";
  return ", from an estimate or a less certain document check (such as a physical licence)";
}

export function ageParams(allowLowAge) {
  const verification = { trust_framework: null };
  if (allowLowAge) verification.assurance_level = { values: ["low", "substantial", "high"] };
  const verified_claims = { verification, claims: { age_over_18: null } };
  return { scope: "openid", prompt: "consent", claims: JSON.stringify({ id_token: { verified_claims } }) };
}

// Keep the current proof separate from the outcome of the latest attempt.
export function ageResult(session) {
  if (!(session.age?.exp * 1000 > Date.now())) delete session.age;
  return { proof: session.age ?? null, reason: session.ageReason };
}

export function ageError(session, reason) {
  session.ageReason = reason;
  return ageResult(session);
}

function save(session, level, exp, allowLowAge, fact = undefined) {
  const now = Math.floor(Date.now() / 1000);
  if (!level || !Number.isFinite(exp) || exp <= now) {
    return ageError(session, allowLowAge ? "NOT_PROVEN_OPTIONAL" : "NOT_PROVEN");
  }
  const prior = ageResult(session).proof;
  delete session.ageReason;
  if (!prior || meetsAssuranceLevel(level, prior.level)) {
    session.age = { level, exp: Math.min(exp, now + 600), evidence: ageEvidence(level, fact) };
  }
  return ageResult(session);
}

export function ageLevel(verifiedClaims, minimum, threshold = 18) {
  let best;
  for (const group of [verifiedClaims].flat()) {
    const level = group?.verification?.assurance_level;
    if (group?.claims?.[`age_over_${threshold}`] === true && meetsAssuranceLevel(level, best ?? minimum)) best = level;
  }
  return best;
}

export function ageToken(session, sub, claims, allowLowAge) {
  if (!sub || claims.sub !== sub) return ageError(session, "SUBJECT_NOT_SIGNED_IN_USER");
  const best = ageLevel(claims.verified_claims, allowLowAge ? "low" : "substantial");
  return save(session, best, claims.exp, allowLowAge);
}

export function agePresentation(session, sub, request, facts, result) {
  if (!result.ok) return ageError(session, result.reason);
  if (!sub || result.sub !== sub) return ageError(session, "SUBJECT_NOT_SIGNED_IN_USER");
  const proof = result.credentials.find(c => acceptsAge(request.credentials[0], facts, c));
  return save(session, proof?.assuranceLevel, proof?.exp, allowsWeakAge(request.credentials[0], facts), proof?.name);
}

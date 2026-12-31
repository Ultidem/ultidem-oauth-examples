import { meetsAssuranceLevel } from "@ultidem/sdk/mrtd";
import { acceptsAge, ageEntry, ageLevel, ageEvidence, allowsWeakAge } from "./age-check.js";

export { ageEvidence };

export function requestEntry(facts, check, allowWeak) {
  if (check.group === "age") return ageEntry(facts, allowWeak, check.disclose);
  const entry = facts.entry(check.fact, check.disclose, { maxAgeDays: check.maxAgeDays });
  if (!entry || check.group !== "document" || allowWeak !== true) return entry;
  const licence = facts.entry("document_identity_low", check.disclose);
  if (!licence || licence.disclose.length !== entry.disclose.length ||
      !entry.disclose.every((slot, i) => slot === licence.disclose[i])) return null;
  entry.facts.push(...licence.facts);
  return entry;
}

export function directMinimum(group, entry, facts) {
  if (group === "age" && allowsWeakAge(entry, facts)) return "low";
  if (group === "document" && entry.facts.some(id => facts.definition(id)?.name === "document_identity_low")) return "low";
  return "substantial";
}

export function acceptsDirectProof(check, entry, facts, proof) {
  if (check.group === "age") return acceptsAge(entry, facts, proof, check.disclose[0]);
  if (!proof || !entry.facts.includes(proof.fact) ||
      !check.disclose.every(name => proof.disclosed[name] !== undefined)) return false;
  // Email proves control and has no document assurance level.
  if (check.fact === "email") return true;
  if (check.group === "citizenship" && proof.disclosed.citizen !== 1) return false;
  return meetsAssuranceLevel(proof.assuranceLevel, directMinimum(check.group, entry, facts));
}

export function oidcMinimum(group, allowWeak) {
  return allowWeak === true && (group === "age" || group === "document") ? "low" : "substantial";
}

export function checkEvidence(group, level, fact) {
  if (group === "age") return ageEvidence(level, fact);
  if (group !== "document") return "";
  return level === "low" ? ", from a physical licence" : ageEvidence(level);
}

export function retryHint(group, minimum) {
  if (group === "citizenship") return "Citizenship needs a passport scanned in the One app and matched to your face.";
  if (minimum === "substantial" && (group === "age" || group === "document")) {
    return "If you have an age estimate or a scanned driving licence, turn on “Also accept weaker checks” and try again.";
  }
  return "";
}

// ICAO 3-letter codes, which OIDC4IDA nationalities carries.
const ICAO_CODES = { US: "USA", GB: "GBR", CA: "CAN", AU: "AUS", NZ: "NZL" };

// A provider can return several groups. Keep the strongest complete answer
// for this check, without mixing fields from groups at different levels.
export function oidcProof(check, verifiedClaims, minimum) {
  if (check.group === "age") {
    const level = ageLevel(verifiedClaims, minimum, check.threshold);
    return level ? { level, disclosed: { [check.disclose[0]]: 1 } } : null;
  }
  let best = null;
  for (const entry of [verifiedClaims].flat()) {
    const level = entry?.verification?.assurance_level;
    const claims = entry?.claims;
    if (!claims || !meetsAssuranceLevel(level, minimum)) continue;
    if (best && meetsAssuranceLevel(best.level, level)) continue;
    if (check.group === "citizenship" && Array.isArray(claims.nationalities) &&
      claims.nationalities.some(code => code === check.country || (typeof code === "string" && code === ICAO_CODES[check.country]))) {
      best = { level, disclosed: { citizen: 1 } };
    } else if (check.group === "document" && check.disclose.every(name => claims[name])) {
      best = { level, disclosed: Object.fromEntries(check.disclose.map(name => [name, claims[name]])) };
    }
  }
  return best;
}

export function hasStrongAssurance(check) {
  return meetsAssuranceLevel(check.level, "substantial");
}

// Never extend the issuer's expiry. Recheck after ten minutes at the latest.
// An omitted or insufficient proof says nothing about an earlier approval.
export function recordChecks(account, checks, tokenExpiry) {
  const passed = {};
  const verifiedAt = Date.now();
  for (const check of checks) {
    const { id, status, disclosed, level, exp } = check;
    if (status !== "verified") continue;
    const prior = account.checks[id];
    if (prior?.exp * 1000 > verifiedAt && meetsAssuranceLevel(prior.level, "low") &&
        !meetsAssuranceLevel(level, prior.level)) {
      check.keptStronger = true;
      continue;
    }
    passed[id] = { disclosed, level, verifiedAt,
      exp: Math.min(tokenExpiry ?? exp, Math.floor(verifiedAt / 1000) + 600) };
  }
  Object.assign(account.checks, passed);
  return passed;
}

import { ASSURANCE_BIT } from "@ultidem/sdk/mrtd";

const bits = (...names) => names.reduce((value, name) => value | (1 << ASSURANCE_BIT[name]), 0);

// A US passport with a verified government signature and live face match.
// Neither chip authentication bit is set.
export const usPassport = bits("EVIDENCE_CHIP", "PASSIVE_AUTH", "TRUST_ANCHOR_PKD",
  "DS_VALID_AT_SIGNING", "DOC_NOT_EXPIRED", "HOLDER_FACE_MATCH", "HOLDER_LIVENESS");

export const physicalLicence = bits("EVIDENCE_PRINTED_DOCUMENT", "PRINTED_BARCODE_DECODED",
  "DOC_NOT_EXPIRED", "HOLDER_FACE_MATCH_ATTESTED", "HOLDER_LIVENESS_ATTESTED");

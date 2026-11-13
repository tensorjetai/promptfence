import type { FindingType, PolicyDecision, PolicyPreset, ScanResult, TeamPolicy } from "@promptfence/shared";
import { DEFAULT_AI_TOOL_DOMAINS } from "@promptfence/shared";

export const DEFAULT_POLICY: TeamPolicy = {
  id: "default-policy",
  teamId: "demo-team",
  preset: "balanced",
  allowSendAnyway: true,
  customTerms: [],
  toolDomains: [...DEFAULT_AI_TOOL_DOMAINS],
  storeRawPrompts: false,
  updatedAt: new Date(0).toISOString()
};

export const SECRET_FINDING_TYPES: ReadonlySet<FindingType> = new Set<FindingType>([
  "api_key",
  "basic_auth",
  "bearer_token",
  "cloud_connection_string",
  "jwt",
  "oauth_token",
  "password",
  "private_key",
  "session_cookie",
  "database_url",
  "high_entropy_secret",
  "url_credential",
  "webhook_url"
]);

const STRICT_BLOCK_TYPES = new Set<FindingType>([
  ...SECRET_FINDING_TYPES,
  "ssn",
  "credit_card",
  "bank_account",
  "routing_number",
  "iban",
  "swift_bic",
  "card_security_code",
  "pin",
  "tax_id",
  "government_id",
  "certificate_license",
  "physical_address",
  "vehicle_identifier",
  "biometric_identifier",
  "web_url",
  "crypto_wallet",
  "health_data"
]);

export function decidePolicy(scan: ScanResult, policy: TeamPolicy): PolicyDecision {
  if (scan.findings.length === 0) {
    return {
      action: "allow",
      riskScore: 0,
      reason: "No sensitive data detected.",
      blockedTypes: [],
      redactableTypes: []
    };
  }

  const types = scan.findingTypes;
  const secretTypes = types.filter((type) => SECRET_FINDING_TYPES.has(type));
  const strictBlocks = types.filter((type) => STRICT_BLOCK_TYPES.has(type));

  if (secretTypes.length > 0) {
    return {
      action: "block",
      riskScore: scan.riskScore,
      reason: "Secrets and credentials cannot be sent to public AI tools.",
      blockedTypes: secretTypes,
      redactableTypes: types.filter((type) => !secretTypes.includes(type))
    };
  }

  if (policy.preset === "light") {
    return {
      action: "warn",
      riskScore: scan.riskScore,
      reason: "Sensitive data detected. Review before sending.",
      blockedTypes: [],
      redactableTypes: types
    };
  }

  if (policy.preset === "strict" && strictBlocks.length > 0) {
    return {
      action: "block",
      riskScore: scan.riskScore,
      reason: "Strict policy blocks detected sensitive data.",
      blockedTypes: strictBlocks,
      redactableTypes: types.filter((type) => !strictBlocks.includes(type))
    };
  }

  return {
    action: "redact",
    riskScore: scan.riskScore,
    reason: "Sensitive data should be redacted before sending.",
    blockedTypes: [],
    redactableTypes: types
  };
}

export function policyFromPreset(preset: PolicyPreset): TeamPolicy {
  return {
    ...DEFAULT_POLICY,
    preset,
    allowSendAnyway: preset !== "strict",
    updatedAt: new Date().toISOString()
  };
}

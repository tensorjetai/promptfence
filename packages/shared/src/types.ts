export type FindingType =
  | "email"
  | "phone"
  | "ssn"
  | "credit_card"
  | "bank_account"
  | "routing_number"
  | "iban"
  | "swift_bic"
  | "card_security_code"
  | "pin"
  | "tax_id"
  | "government_id"
  | "certificate_license"
  | "date_of_birth"
  | "physical_address"
  | "ip_address"
  | "device_identifier"
  | "vehicle_identifier"
  | "biometric_identifier"
  | "crypto_wallet"
  | "password"
  | "oauth_token"
  | "api_key"
  | "basic_auth"
  | "bearer_token"
  | "cloud_connection_string"
  | "session_cookie"
  | "web_url"
  | "url_credential"
  | "webhook_url"
  | "jwt"
  | "private_key"
  | "database_url"
  | "high_entropy_secret"
  | "custom_term"
  | "health_data"
  | "legal_data"
  | "accounting_data"
  | "file_upload";

export type PolicyAction = "allow" | "log_only" | "warn" | "redact" | "block";
export type PolicyPreset = "light" | "balanced" | "strict";

export interface ScanFinding {
  id: string;
  type: FindingType;
  label: string;
  severity: "low" | "medium" | "high" | "critical";
  start: number;
  end: number;
  match: string;
  replacement: string;
  context: string;
  reversible?: boolean;
}

export interface TokenVaultEntry {
  token: string;
  value: string;
  type: FindingType;
}

export interface SerializedTokenMap {
  entries: TokenVaultEntry[];
}

export interface ScanResult {
  riskScore: number;
  findings: ScanFinding[];
  findingTypes: FindingType[];
  redactedText: string;
  summary: string;
}

export interface TeamPolicy {
  id: string;
  teamId: string;
  preset: PolicyPreset;
  allowSendAnyway: boolean;
  customTerms: string[];
  toolDomains: string[];
  storeRawPrompts: boolean;
  updatedAt: string;
}

export interface PolicyDecision {
  action: PolicyAction;
  riskScore: number;
  reason: string;
  blockedTypes: FindingType[];
  redactableTypes: FindingType[];
}

export interface RiskEventInput {
  teamId: string;
  userId: string;
  toolDomain: string;
  action: PolicyAction | "send_anyway";
  riskScore: number;
  findingTypes: FindingType[];
  findingCount: number;
  contentHash: string;
  sampleRedactedText: string;
}

export interface RiskEvent extends RiskEventInput {
  id: string;
  createdAt: string;
}

export interface TeamInvite {
  id: string;
  teamId: string;
  email: string | null;
  role: "admin" | "member";
  tokenPreview: string;
  expiresAt: string;
  acceptedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface ExtensionInstall {
  id: string;
  teamId: string;
  userId: string;
  deviceName: string;
  tokenPreview: string;
  lastSeenAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface TeamMember {
  teamId: string;
  userId: string;
  email: string;
  fullName: string | null;
  role: "owner" | "admin" | "member";
  createdAt: string;
}

export interface MspClient {
  id: string;
  ownerTeamId: string;
  name: string;
  contactEmail: string | null;
  status: "prospect" | "onboarding" | "active" | "paused";
  seats: number;
  monthlyPriceCents: number;
  notes: string | null;
  createdAt: string;
  updatedAt: string;
}

export type AppErrorSource = "api" | "extension" | "dashboard";
export type AppErrorSeverity = "info" | "warning" | "error" | "critical";

export interface AppErrorReportInput {
  source: AppErrorSource;
  severity?: AppErrorSeverity;
  surface: string;
  message: string;
  errorName?: string | null;
  stack?: string | null;
  teamId?: string | null;
  userId?: string | null;
  installId?: string | null;
  requestPath?: string | null;
  requestMethod?: string | null;
  releaseVersion?: string | null;
  browser?: string | null;
  pageHost?: string | null;
  context?: Record<string, unknown>;
}

export interface AppErrorReport extends Required<Pick<AppErrorReportInput, "source" | "surface" | "message">> {
  id: string;
  severity: AppErrorSeverity;
  errorName: string | null;
  stack: string | null;
  teamId: string | null;
  userId: string | null;
  installId: string | null;
  requestPath: string | null;
  requestMethod: string | null;
  releaseVersion: string | null;
  browser: string | null;
  pageHost: string | null;
  context: Record<string, unknown>;
  createdAt: string;
}

export type UserFeedbackCategory = "general" | "bug" | "scanner" | "billing" | "extension" | "ux";
export type UserFeedbackSentiment = "positive" | "neutral" | "negative";
export type UserFeedbackStatus = "new" | "reviewing" | "closed";

export interface UserFeedbackInput {
  teamId: string;
  userId?: string | null;
  userEmail?: string | null;
  category: UserFeedbackCategory;
  sentiment?: UserFeedbackSentiment;
  message: string;
  pagePath?: string | null;
}

export interface UserFeedback extends UserFeedbackInput {
  id: string;
  userId: string | null;
  userEmail: string | null;
  sentiment: UserFeedbackSentiment;
  pagePath: string | null;
  status: UserFeedbackStatus;
  createdAt: string;
}

export interface TeamSummary {
  id: string;
  name: string;
  role: "owner" | "admin" | "member";
  createdAt: string;
}

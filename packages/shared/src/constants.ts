export const SUPPORTED_AI_TOOLS = [
  {
    id: "chatgpt",
    label: "ChatGPT",
    domains: ["chatgpt.com", "chat.openai.com", "platform.openai.com"]
  },
  {
    id: "claude",
    label: "Claude",
    domains: ["claude.ai", "platform.claude.com", "console.anthropic.com"]
  },
  {
    id: "gemini",
    label: "Gemini",
    domains: ["gemini.google.com", "aistudio.google.com", "notebooklm.google.com"]
  },
  {
    id: "perplexity",
    label: "Perplexity",
    domains: ["perplexity.ai", "www.perplexity.ai"]
  },
  {
    id: "copilot",
    label: "Microsoft Copilot",
    domains: ["copilot.microsoft.com", "copilot.cloud.microsoft", "m365.cloud.microsoft"]
  },
  {
    id: "grok",
    label: "Grok",
    domains: ["grok.com"]
  },
  {
    id: "deepseek",
    label: "DeepSeek",
    domains: ["chat.deepseek.com"]
  },
  {
    id: "poe",
    label: "Poe",
    domains: ["poe.com"]
  },
  {
    id: "mistral",
    label: "Le Chat Mistral",
    domains: ["chat.mistral.ai"]
  },
  {
    id: "meta",
    label: "Meta AI",
    domains: ["meta.ai", "www.meta.ai"]
  },
  {
    id: "you",
    label: "You.com",
    domains: ["you.com"]
  },
  {
    id: "duck",
    label: "Duck.ai",
    domains: ["duck.ai"]
  },
  {
    id: "huggingchat",
    label: "HuggingChat",
    domains: ["huggingface.co"]
  },
  {
    id: "pi",
    label: "Pi",
    domains: ["pi.ai"]
  }
] as const;

export const DEFAULT_AI_TOOL_DOMAINS = SUPPORTED_AI_TOOLS.flatMap((tool) => tool.domains);

export const FINDING_LABELS = {
  email: "Email address",
  phone: "Phone number",
  ssn: "SSN",
  credit_card: "Credit card",
  bank_account: "Bank account",
  routing_number: "Routing number",
  iban: "IBAN",
  swift_bic: "SWIFT/BIC",
  card_security_code: "Card security code",
  pin: "PIN",
  tax_id: "Tax ID",
  government_id: "Government ID",
  certificate_license: "Certificate/license number",
  date_of_birth: "Date of birth",
  physical_address: "Physical address",
  ip_address: "IP address",
  device_identifier: "Device identifier",
  vehicle_identifier: "Vehicle identifier",
  biometric_identifier: "Biometric identifier",
  crypto_wallet: "Crypto wallet",
  password: "Password",
  oauth_token: "OAuth/API token",
  api_key: "API key",
  basic_auth: "Basic auth credentials",
  bearer_token: "Bearer token",
  cloud_connection_string: "Cloud connection string",
  session_cookie: "Session cookie",
  web_url: "Web URL",
  url_credential: "URL credential",
  webhook_url: "Webhook URL",
  jwt: "JWT",
  private_key: "Private key",
  database_url: "Database URL",
  high_entropy_secret: "High-entropy token",
  custom_term: "Sensitive term",
  health_data: "Health data",
  legal_data: "Legal/client data",
  accounting_data: "Accounting data",
  file_upload: "File upload"
} as const;

export const TEAM_POLICY_TEMPLATES = [
  {
    id: "saas_engineering",
    label: "SaaS & Engineering",
    industry: "Software & cloud engineering",
    preset: "balanced",
    allowSendAnyway: false,
    description: "Strict credential blocks with custom internal service names and deployment markers.",
    customTerms: ["prod-db-primary", "internal-admin-token", "staging-vpc", "customer-tenant-dump"]
  },
  {
    id: "healthcare_hipaa",
    label: "Healthcare / HIPAA",
    industry: "Healthcare & clinical operations",
    preset: "strict",
    allowSendAnyway: false,
    description: "Zero overrides on protected health records, MRNs, claims, and patient intake fields.",
    customTerms: ["patient_mrn", "icd10_diagnosis", "hipaa_phi", "claim_subscriber_id", "clinical_intake"]
  },
  {
    id: "financial_accounting",
    label: "Financial & Accounting",
    industry: "Accounting, tax & advisory",
    preset: "strict",
    allowSendAnyway: false,
    description: "Locks banking, tax IDs, ledger exports, and client portfolio identifiers before upload.",
    customTerms: ["ein_filing", "wire_routing", "audit_workpaper", "gl_trial_balance", "portfolio_nav"]
  },
  {
    id: "legal_advisory",
    label: "Legal & Advisory",
    industry: "Legal & professional services",
    preset: "balanced",
    allowSendAnyway: false,
    description: "Masks client PII while preventing disclosure of privileged matter names and M&A codewords.",
    customTerms: ["privileged_attorney_client", "project_meridian_ma", "settlement_schedule", "nda_counterparty"]
  }
] as const;

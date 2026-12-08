import type { FindingType, ScanFinding } from "@promptfence/shared";
import {
  countAlphaNumeric,
  hasEmbeddedDatabasePassword,
  isAzureStorageSasToken,
  isAzureStorageSasUrl,
  isBasicAuthCredential,
  isIpv4,
  isLikelyDeviceIdentifier,
  isLikelyGeographicSubdivision,
  isLikelyIpv6,
  isLikelyLicensePlate,
  isLikelyPersonName,
  isLikelyPhone,
  isLikelySecretLiteral,
  isLikelyWebUrl,
  isPrivateIpv4,
  isValidCalendarDate,
  isValidIban,
  isValidNanpPhone,
  isValidSsn,
  isValidVin,
  passesAbaRoutingChecksum,
  passesLuhn
} from "./validators";

export interface Detector {
  type: FindingType;
  severity: ScanFinding["severity"];
  replacement: string;
  pattern: RegExp;
  valueGroup?: number;
  validate?: (value: string) => boolean;
}

function decodeSecretPart(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function hasSecretCredentialPair(value: string): boolean {
  const separator = value.indexOf(":");
  if (separator <= 0 || separator === value.length - 1) {
    return false;
  }
  return isLikelySecretLiteral(decodeSecretPart(value.slice(separator + 1)));
}

function hasJdbcSecretPassword(value: string): boolean {
  const password = /[?;&](?:password|pwd)=([^&;\s"'`<>]{3,})/i.exec(value)?.[1];
  return Boolean(password && isLikelySecretLiteral(decodeSecretPart(password)));
}

function hasAdoSecretPassword(value: string): boolean {
  const password = /\b(?:Password|Pwd)\s*=\s*([^;"'\s]{3,})/i.exec(value)?.[1];
  return Boolean(password && isLikelySecretLiteral(decodeSecretPart(password)));
}

export const DETECTORS: Detector[] = [
  {
    type: "email",
    severity: "medium",
    replacement: "[EMAIL]",
    pattern: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi
  },
  {
    type: "email",
    severity: "medium",
    replacement: "[EMAIL]",
    pattern: /\b[A-Z0-9._%+-]+\s*(?:\[at\]|\(at\)|\sat\s)\s*[A-Z0-9.-]+\s*(?:\[dot\]|\(dot\)|\sdot\s)\s*[A-Z]{2,}\b/gi
  },
  {
    type: "phone",
    severity: "medium",
    replacement: "[PHONE]",
    pattern:
      /(?:^|[^\w])((?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?:\s*(?:x|ext\.?)\s*\d{1,6})?)(?=$|[^\w])/gi,
    valueGroup: 1,
    validate: isValidNanpPhone
  },
  {
    type: "phone",
    severity: "medium",
    replacement: "[PHONE]",
    pattern:
      /(?:^|[^\w])(\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,5}\d{2,4}(?:\s*(?:x|ext\.?)\s*\d{1,6})?)(?=$|[^\w])/gi,
    valueGroup: 1,
    validate: isLikelyPhone
  },
  {
    type: "ssn",
    severity: "critical",
    replacement: "[SSN]",
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    validate: isValidSsn
  },
  {
    type: "ssn",
    severity: "critical",
    replacement: "[SSN]",
    pattern: /\b(?:ssn|social security(?: number)?)\s*[:#-]?\s*(\d{3}[-\s]?\d{2}[-\s]?\d{4})\b/gi,
    valueGroup: 1,
    validate: isValidSsn
  },
  {
    type: "credit_card",
    severity: "critical",
    replacement: "[CREDIT_CARD]",
    pattern: /\b(?:\d[ -]*?){13,19}\b/g
  },
  {
    type: "routing_number",
    severity: "high",
    replacement: "[ROUTING_NUMBER]",
    pattern: /\b(?:routing|aba)\s*(?:number|#)?\s*[:#-]?\s*(\d{9})\b/gi,
    valueGroup: 1,
    validate: passesAbaRoutingChecksum
  },
  {
    type: "bank_account",
    severity: "high",
    replacement: "[BANK_ACCOUNT]",
    pattern: /\b(?:account|acct)\s*(?:number|#)?\s*[:#-]?\s*\d{6,17}\b/gi
  },
  {
    type: "iban",
    severity: "high",
    replacement: "[IBAN]",
    pattern: /\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){11,30}\b/gi,
    validate: isValidIban
  },
  {
    type: "swift_bic",
    severity: "high",
    replacement: "[SWIFT_BIC]",
    pattern: /\b(?:swift|bic)\s*(?:code)?\s*[:#-]?\s*([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b/gi,
    valueGroup: 1
  },
  {
    type: "card_security_code",
    severity: "critical",
    replacement: "[CVV]",
    pattern: /\b(?:cvv|cvc|cid|card security code)\s*[:#-]?\s*(\d{3,4})\b/gi,
    valueGroup: 1
  },
  {
    type: "pin",
    severity: "critical",
    replacement: "[PIN]",
    pattern: /\b(?:pin|passcode)\s*[:#-]?\s*(\d{4,8})\b/gi,
    valueGroup: 1
  },
  {
    type: "tax_id",
    severity: "high",
    replacement: "[TAX_ID]",
    pattern: /\b(?:EIN|TIN|tax id|employer identification number)\s*[:#-]?\s*(\d{2}-?\d{7})\b/gi,
    valueGroup: 1
  },
  {
    type: "government_id",
    severity: "high",
    replacement: "[GOVERNMENT_ID]",
    pattern:
      /\b(?:passport|driver'?s license|drivers license|dl|national id)\s*(?:number|no\.?|#)?\s*[:#-]?\s*([A-Z0-9][A-Z0-9 -]{5,24})\b/gi,
    valueGroup: 1,
    validate: (value) => countAlphaNumeric(value) >= 6
  },
  {
    type: "certificate_license",
    severity: "high",
    replacement: "[CERTIFICATE_LICENSE]",
    pattern:
      /\b(?:(?:medical|professional|nursing|clinician|provider)\s+(?:certificate|license|licence)(?:\s*(?:number|no\.?|#))?|(?:certificate|license|licence)\s*(?:number|no\.?|#))\s*[:#-]?\s*([A-Z]{1,8}[- ]?\d[A-Z0-9-]{3,24})\b/gi,
    valueGroup: 1,
    validate: (value) => countAlphaNumeric(value) >= 5
  },
  {
    type: "date_of_birth",
    severity: "high",
    replacement: "[DOB]",
    pattern:
      /["']?\b(?:dob|date\s+of\s+birth|birth\s+date|dateOfBirth|birthDate|date[_-]?of[_-]?birth|birth[_-]?date)\b["']?\s*[:#=-]\s*["']?((?:\d{1,2}[/-]){2}\d{2,4}|\d{4}-\d{2}-\d{2}|[A-Z][a-z]{2,8}\s+\d{1,2},?\s+\d{4})(?=["'\s,.;}]|$)/gi,
    valueGroup: 1,
    validate: isValidCalendarDate
  },
  {
    type: "physical_address",
    severity: "medium",
    replacement: "[ADDRESS]",
    pattern:
      /\b\d{1,6}\s+[A-Z0-9.'-]+(?:\s+[A-Z0-9.'-]+){0,4}\s+(?:street|st\.?|avenue|ave\.?|road|rd\.?|boulevard|blvd\.?|lane|ln\.?|drive|dr\.?|court|ct\.?|way|place|pl\.?|terrace|ter\.?|parkway|pkwy\.?|circle|cir\.?|highway|hwy\.?|trail|trl\.?|crescent|cres\.?|plaza|plz\.?|mall)\b/gi
  },
  {
    type: "physical_address",
    severity: "medium",
    replacement: "[ADDRESS]",
    pattern: /\b(?:mailing|home|residential|patient|member)\s+address\s*[:#-]?\s*(P\.?\s*O\.?\s*Box\s+\d{1,10})\b/gi,
    valueGroup: 1
  },
  {
    type: "physical_address",
    severity: "medium",
    replacement: "[ADDRESS]",
    pattern:
      /["']?\b(?:(?:patient|member|home|mailing|residential)[ _-]?(?:city|county|zip|zipcode|zipCode|postal[ _-]?code)|(?:patientCity|memberCity|homeCity|mailingCity|residentialCity|patientCounty|memberCounty|homeCounty|mailingCounty|residentialCounty|patientZip|memberZip|homeZip|mailingZip|residentialZip|patientPostalCode|memberPostalCode|homePostalCode|mailingPostalCode|residentialPostalCode)|postal[ _-]?code|zipCode)\b["']?\s*[:=#-]\s*["']?([A-Z][A-Z .'-]{1,40}|\d{5}(?:-\d{4})?)(?=["'\s,.;}]|$)/gi,
    valueGroup: 1,
    validate: isLikelyGeographicSubdivision
  },
  {
    type: "ip_address",
    severity: "medium",
    replacement: "[IP_ADDRESS]",
    pattern: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    validate: isPrivateIpv4
  },
  {
    type: "web_url",
    severity: "medium",
    replacement: "[WEB_URL]",
    pattern:
      /["']?\b(?:patient[ _-]?portal[ _-]?url|patient[ _-]?url|portalUrl|patientPortalUrl|recordUrl|profileUrl|profile[ _-]?url|member[ _-]?profile[ _-]?url|face[ _-]?photo[ _-]?url|facePhotoUrl|photo[ _-]?url)\b["']?\s*[:=#-]\s*["']?(https?:\/\/[^\s"'<>]+)(?=["'\s,;}]|$)/gi,
    valueGroup: 1,
    validate: isLikelyWebUrl
  },
  {
    type: "device_identifier",
    severity: "medium",
    replacement: "[DEVICE_ID]",
    pattern: /\b(?:[0-9A-F]{2}[:-]){5}[0-9A-F]{2}\b/gi
  },
  {
    type: "device_identifier",
    severity: "medium",
    replacement: "[DEVICE_ID]",
    pattern: /\bIMEI\s*[:#-]?\s*(\d{15})\b/gi,
    valueGroup: 1,
    validate: passesLuhn
  },
  {
    type: "device_identifier",
    severity: "medium",
    replacement: "[DEVICE_ID]",
    pattern: /\bMEID\s*[:#-]?\s*([A-F0-9]{14}|[A-F0-9]{18})\b/gi,
    valueGroup: 1
  },
  {
    type: "device_identifier",
    severity: "medium",
    replacement: "[DEVICE_ID]",
    pattern:
      /["']?\b(?:device[ _-]?serial(?:[ _-]?(?:number|no\.?))?|device[ _-]?id|deviceId|udid|serial[ _-]?number)\b["']?\s*[:=#-]?\s*["']?([A-Z0-9][A-Z0-9._:-]{5,80})(?=["'\s,.;}]|$)/gi,
    valueGroup: 1,
    validate: isLikelyDeviceIdentifier
  },
  {
    type: "vehicle_identifier",
    severity: "high",
    replacement: "[VEHICLE_ID]",
    pattern: /\b(?:vin|vehicle identification number)\s*[:#-]?\s*([A-HJ-NPR-Z0-9]{17})\b/gi,
    valueGroup: 1,
    validate: isValidVin
  },
  {
    type: "vehicle_identifier",
    severity: "high",
    replacement: "[VEHICLE_ID]",
    pattern: /\b(?:license plate|plate number|vehicle plate)\s*[:#-]?\s*([A-Z0-9]{1,4}[- ]?[A-Z0-9]{2,4})\b/gi,
    valueGroup: 1,
    validate: isLikelyLicensePlate
  },
  {
    type: "biometric_identifier",
    severity: "high",
    replacement: "[BIOMETRIC_ID]",
    pattern:
      /["']?\b(?:fingerprint(?:[ _-]?(?:id|hash|template))?|fingerprintId|voiceprint(?:[ _-]?(?:id|hash|template))?|voiceprintHash|retinal(?:[ _-]?scan)?(?:[ _-]?(?:id|hash|template))?|iris(?:[ _-]?scan)?(?:[ _-]?(?:id|hash|template))?|biometric(?:[ _-]?(?:id|hash|template)))\b["']?\s*[:=#-]\s*["']?([A-Za-z0-9][A-Za-z0-9._:-]{5,128})(?=["'\s,.;}]|$)/gi,
    valueGroup: 1,
    validate: (value) => countAlphaNumeric(value) >= 6
  },
  {
    type: "crypto_wallet",
    severity: "high",
    replacement: "[CRYPTO_WALLET]",
    pattern: /\b(?:0x[a-fA-F0-9]{40}|bc1[ac-hj-np-z02-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g
  },
  {
    type: "password",
    severity: "critical",
    replacement: "[PASSWORD]",
    pattern:
      /["']?\b(?:password|passwd|pwd|passphrase|pgpassword|mysql_pwd|(?:[a-z0-9]+[._-])+(?:password|passwd|pwd|passphrase))\b["']?\s*[:=]\s*(["'])(.{8,128}?)\1/gi,
    valueGroup: 2,
    validate: isLikelySecretLiteral
  },
  {
    type: "password",
    severity: "critical",
    replacement: "[PASSWORD]",
    pattern:
      /["']?\b(?:password|passwd|pwd|passphrase|pgpassword|mysql_pwd|(?:[a-z0-9]+[._-])+(?:password|passwd|pwd|passphrase))\b["']?\s*[:=]\s*([^\s"',;`}{]{8,128})/gi,
    valueGroup: 1,
    validate: isLikelySecretLiteral
  },
  {
    type: "cloud_connection_string",
    severity: "critical",
    replacement: "[CLOUD_CONNECTION_STRING]",
    pattern:
      /\bDefaultEndpointsProtocol=https;AccountName=[A-Za-z0-9-]{3,24};AccountKey=[A-Za-z0-9+/=]{40,120};EndpointSuffix=[A-Za-z0-9.-]+\b/g
  },
  {
    type: "cloud_connection_string",
    severity: "critical",
    replacement: "[CLOUD_CONNECTION_STRING]",
    pattern:
      /\bhttps?:\/\/[A-Z0-9-]+\.(?:blob|dfs|file|queue|table)\.core\.(?:windows\.net|usgovcloudapi\.net|chinacloudapi\.cn|cloudapi\.de)\/[^\s"'`<>]+/gi,
    validate: isAzureStorageSasUrl
  },
  {
    type: "cloud_connection_string",
    severity: "critical",
    replacement: "[CLOUD_CONNECTION_STRING]",
    pattern: /["']?\bAccountKey\b["']?\s*[:=]\s*["']?([A-Za-z0-9+/]{40,120}={0,2})(?=["';\s]|$)/gi,
    valueGroup: 1,
    validate: isLikelySecretLiteral
  },
  {
    type: "cloud_connection_string",
    severity: "critical",
    replacement: "[CLOUD_CONNECTION_STRING]",
    pattern: /["']?\bSharedAccessSignature\b["']?\s*[:=]\s*["']?([^\s"'`;]{20,2048})/gi,
    valueGroup: 1,
    validate: isAzureStorageSasToken
  },
  {
    type: "session_cookie",
    severity: "critical",
    replacement: "[SESSION_COOKIE]",
    pattern:
      /\b(?:(?:Set-)?Cookie:\s*)?(?:__Secure-|__Host-)?(?:PHPSESSID|JSESSIONID|ASP\.NET_SessionId|CFID|CFTOKEN)=([^;\s,]{16,512})/gi,
    valueGroup: 1,
    validate: isLikelySecretLiteral
  },
  {
    type: "session_cookie",
    severity: "critical",
    replacement: "[SESSION_COOKIE]",
    pattern:
      /["']?\b(?:(?:Set-)?Cookie:\s*)?(?:__Secure-|__Host-)?(?:next-auth\.session-token|sessionid|session[_-]?id|(?:_?[a-z0-9]+[._-])?session|connect\.sid|sid|auth[_-]?token|session[_-]?token|sessionToken)\b["']?\s*[:=]\s*["']?([^;"'\s,}&]{24,512})/gi,
    valueGroup: 1,
    validate: isLikelySecretLiteral
  },
  {
    type: "api_key",
    severity: "critical",
    replacement: "[API_KEY]",
    pattern:
      /\b(?:whsec_[A-Za-z0-9+/_-]{32,64}|sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|sbp_[A-Za-z0-9_-]{20,}|sb_secret_[A-Za-z0-9_-]{20,}|pdl_sdbx_apikey_[A-Za-z0-9_-]{20,}|pdl_(?:live|sandbox|test)_[A-Za-z0-9_-]{20,}|vercel_blob_rw_[A-Za-z0-9_-]{20,}|xai-[A-Za-z0-9_-]{20,}|gsk_[A-Za-z0-9_-]{20,}|pplx-[A-Za-z0-9_-]{20,}|pcsk_[A-Za-z0-9_-]{20,}|lin_api_[A-Za-z0-9_-]{20,}|ntn_[A-Za-z0-9_-]{20,}|sk-or-v1-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|github_pat_[A-Za-z0-9_]{22,}|gh[opsu]_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{40,}|hf_[A-Za-z0-9]{20,}|re_[A-Za-z0-9_]{20,}|SK[0-9a-fA-F]{32})\b/g
  },
  {
    type: "oauth_token",
    severity: "critical",
    replacement: "[OAUTH_TOKEN]",
    pattern:
      /["']?\b(?:access[_-]?token|refresh[_-]?token|id[_-]?token|oauth[_-]?token)\b["']?\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{20,512})/gi,
    valueGroup: 1,
    validate: isLikelySecretLiteral
  },
  {
    type: "api_key",
    severity: "critical",
    replacement: "[API_KEY]",
    pattern:
      /["']?\b(?:api[_-]?key|secret[_-]?key|token|(?:aws[_-]?)?secret[_-]?access[_-]?key|client[_-]?secret|webhook[_-]?secret|service[_-]?role[_-]?key|private[_-]?(?:key(?:[_-]?(?:b64|base64))?|token)|signing[_-]?key|master[_-]?key|_?auth[_-]?token|npm[_-]?token|yarn[_-]?npm[_-]?auth[_-]?token|node[_-]?auth[_-]?token|(?:[a-z0-9]+[._-])+(?:secret|token|api[_-]?key|private[_-]?key(?:[_-]?(?:b64|base64))?|signing[_-]?key|master[_-]?key|auth[_-]?token))\b["']?\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{16,512})/gi,
    valueGroup: 1,
    validate: isLikelySecretLiteral
  },
  {
    type: "basic_auth",
    severity: "critical",
    replacement: "[BASIC_AUTH]",
    pattern: /["']?\bAuthorization\b["']?\s*:\s*["']?Basic\s+([A-Za-z0-9+/]{12,}={0,2})(?=["'\s,;}]|$)/gi,
    valueGroup: 1,
    validate: isBasicAuthCredential
  },
  {
    type: "basic_auth",
    severity: "critical",
    replacement: "[BASIC_AUTH]",
    pattern: /["']?\bauth\b["']?\s*:\s*["']?([A-Za-z0-9+/]{12,}={0,2})(?=["'\s,;}]|$)/gi,
    valueGroup: 1,
    validate: isBasicAuthCredential
  },
  {
    type: "bearer_token",
    severity: "critical",
    replacement: "[BEARER_TOKEN]",
    pattern: /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})(?=$|[\s"',;}\]])/gi,
    valueGroup: 1,
    validate: isLikelySecretLiteral
  },
  {
    type: "url_credential",
    severity: "critical",
    replacement: "[URL_CREDENTIAL]",
    pattern: /\bhttps?:\/\/([^/\s:@?#]+:[^/\s@?#]+)@(?:\[[0-9A-F:.]+\]|[A-Z0-9._-]+)(?::\d+)?(?:[/?#][^\s"'<>]*)?/gi,
    valueGroup: 1,
    validate: hasSecretCredentialPair
  },
  {
    type: "webhook_url",
    severity: "critical",
    replacement: "[WEBHOOK_URL]",
    pattern:
      /\bhttps:\/\/hooks\.slack\.com\/services\/[A-Z0-9]{8,}\/[A-Z0-9]{8,}\/[A-Za-z0-9_-]{16,}\b|https:\/\/(?:discord(?:app)?\.com|canary\.discord\.com)\/api\/webhooks\/\d{15,25}\/[A-Za-z0-9_-]{24,}\b/gi
  },
  {
    type: "jwt",
    severity: "critical",
    replacement: "[JWT]",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g
  },
  {
    type: "private_key",
    severity: "critical",
    replacement: "[PRIVATE_KEY]",
    pattern:
      /-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY-----[\s\S]+?-----END (?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]+?-----END PGP PRIVATE KEY BLOCK-----/g
  },
  {
    type: "database_url",
    severity: "critical",
    replacement: "[DATABASE_URL]",
    pattern: /\bjdbc:(?:postgresql|mysql|mariadb|sqlserver):\/\/[^\s"',`<>]+/gi,
    validate: hasJdbcSecretPassword
  },
  {
    type: "database_url",
    severity: "critical",
    replacement: "[DATABASE_URL]",
    pattern:
      /\b(?:Server|Data Source|Host|Addr|Address|Network Address)\s*=\s*[^;\n\r]{1,256};(?=[^\n\r]{0,1024}\b(?:Password|Pwd)\s*=)[^\n\r]{0,1024}/gi,
    validate: hasAdoSecretPassword
  },
  {
    type: "database_url",
    severity: "critical",
    replacement: "[DATABASE_URL]",
    pattern:
      /\b(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver|amqp|amqps):\/\/[^\s"',`<>]+/gi,
    validate: hasEmbeddedDatabasePassword
  }
];

export const CONTEXT_DETECTORS: Array<{
  type: FindingType;
  severity: ScanFinding["severity"];
  replacement: string;
  terms: string[];
}> = [
  {
    type: "health_data",
    severity: "high",
    replacement: "[HEALTH_DATA]",
    terms: [
      "patient portal",
      "patient id",
      "medical diagnosis",
      "diagnosis code",
      "medication",
      "prescription",
      "hypertension",
      "lisinopril",
      "diabetes",
      "icd-10"
    ]
  },
  {
    type: "legal_data",
    severity: "medium",
    replacement: "[LEGAL_DATA]",
    terms: [
      "retainer",
      "settlement",
      "privileged",
      "attorney-client",
      "client matter",
      "deposition",
      "lawsuit",
      "nda",
      "subpoena"
    ]
  },
  {
    type: "accounting_data",
    severity: "medium",
    replacement: "[ACCOUNTING_DATA]",
    terms: ["w-2", "1099", "payroll", "return transcript", "invoice", "bookkeeping", "profit and loss", "balance sheet"]
  }
];

export const CONTEXT_VALUE_DETECTORS: Detector[] = [
  {
    type: "health_data",
    severity: "high",
    replacement: "[HEALTH_DATA]",
    pattern:
      /["']?\b(?:patient(?:[ _-]?name)?|patientName|member[ _-]?name|memberName|insured[ _-]?name|insuredName|subscriber[ _-]?name|subscriberName|guarantor[ _-]?name|guarantorName|policy[ _-]?holder[ _-]?name|policyHolderName|physician[ _-]?name|physicianName|provider[ _-]?name|providerName|clinician[ _-]?name|clinicianName|doctor[ _-]?name|doctorName|attending[ _-]?physician(?:[ _-]?name)?|attendingPhysician|referring[ _-]?provider(?:[ _-]?name)?|referringProvider)\b["']?\s*[:=]\s*["']?((?:Dr\.?\s+)?[A-Z][A-Z.'-]*(?:\s+(?:[A-Z]\.?\s+)?[A-Z][A-Z.'-]*){1,4})(?=["'\n,.;}]|$)/gi,
    valueGroup: 1,
    validate: isLikelyPersonName
  },
  {
    type: "health_data",
    severity: "high",
    replacement: "[HEALTH_DATA]",
    pattern:
      /["']?\b(?:admission(?:[ _-]?date)?|admissionDate|admitted(?:[ _-]?on)?|discharge(?:[ _-]?date)?|dischargeDate|discharged(?:[ _-]?on)?|date[ _-]?of[ _-]?death|death[ _-]?date|deathDate|appointment[ _-]?date|appointmentDate|service[ _-]?date|serviceDate|procedure[ _-]?date|procedureDate|encounter[ _-]?date|encounterDate|visit[ _-]?date|visitDate|claim[ _-]?date|claimDate|specimen(?:[ _-]?collection)?[ _-]?date|specimenDate|specimenCollectionDate|collection[ _-]?date|collectionDate|surgery[ _-]?date|surgeryDate|treatment[ _-]?date|treatmentDate)\b["']?\s*[:#=-]?\s*["']?((?:\d{1,2}[/-]){2}\d{2,4}|\d{4}-\d{2}-\d{2}|[A-Z][a-z]{2,8}\s+\d{1,2},?\s+\d{4})(?=["'\s,.;}]|$)/gi,
    valueGroup: 1,
    validate: (value) => isValidCalendarDate(value, true)
  },
  {
    type: "health_data",
    severity: "high",
    replacement: "[HEALTH_DATA]",
    pattern:
      /["']?\b(?:patient[ _-]?age|member[ _-]?age|patientAge|memberAge)\b["']?\s*[:=]\s*["']?(9[0-9]|[1-9]\d{2})(?=["'\s,.;}]|$)/g,
    valueGroup: 1
  },
  {
    type: "health_data",
    severity: "high",
    replacement: "[HEALTH_DATA]",
    pattern:
      /["']?\b(?:mrn|medical[ _-]?record(?:[ _-]?(?:number|no\.?))?|medicalRecordNumber|patient[ _-]?id|patientId|insurance[ _-]?id|insuranceId|member[ _-]?id|memberId|policy[ _-]?(?:number|no\.?)|policyNumber|beneficiary[ _-]?(?:id|number)|beneficiaryId|beneficiaryNumber|subscriber[ _-]?id|subscriberId|npi)\b["']?\s*[:#=-]?\s*["']?([A-Z0-9][A-Z0-9._-]{4,40})(?=["'\s,.;}]|$)/gi,
    valueGroup: 1
  },
  {
    type: "health_data",
    severity: "high",
    replacement: "[HEALTH_DATA]",
    pattern: /\b(?:diagnosis code|icd-?10(?:-cm)?)\s*[:#-]?\s*([A-TV-Z][0-9][0-9A-Z](?:\.[0-9A-Z]{1,4})?)\b/gi,
    valueGroup: 1
  },
  {
    type: "ip_address",
    severity: "medium",
    replacement: "[IP_ADDRESS]",
    pattern:
      /\b(?:ip(?:v4)? address|client ip|source ip|remote addr|login ip)\s*[:=#-]?\s*((?:\d{1,3}\.){3}\d{1,3})\b/gi,
    valueGroup: 1,
    validate: isIpv4
  },
  {
    type: "ip_address",
    severity: "medium",
    replacement: "[IP_ADDRESS]",
    pattern: /\b(?:ipv6|ip address)\s*[:=#-]?\s*([0-9a-f:]{3,39})\b/gi,
    valueGroup: 1,
    validate: isLikelyIpv6
  }
];

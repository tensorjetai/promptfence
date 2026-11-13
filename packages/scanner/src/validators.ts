export function passesLuhn(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) {
    return false;
  }

  let sum = 0;
  let doubleDigit = false;

  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);
    if (doubleDigit) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    doubleDigit = !doubleDigit;
  }

  return sum % 10 === 0;
}

export function hasDeviceIdentifierLabelBefore(text: string, start: number): boolean {
  const prefix = text.slice(Math.max(0, start - 32), start).toLowerCase();
  return /\b(?:imei|meid|udid|device[ _-]?id)\s*[:#=-]?\s*$/.test(prefix);
}

export function isValidSsn(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  if (!/^\d{9}$/.test(digits)) {
    return false;
  }

  const area = Number(digits.slice(0, 3));
  return area !== 0 && area !== 666 && area < 900 && digits.slice(3, 5) !== "00" && digits.slice(5) !== "0000";
}

export function isValidNanpPhone(value: string): boolean {
  const core = value.replace(/\s*(?:x|ext\.?)\s*\d{1,6}\s*$/i, "");
  const digits = core.replace(/\D/g, "");
  const national = digits.length === 11 && digits.startsWith("1") ? digits.slice(1) : digits;
  return national.length === 10 && /^[2-9]\d{2}[2-9]\d{6}$/.test(national) && !/^(\d)\1+$/.test(national);
}

export function isLikelyPhone(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  return digits.length >= 10 && digits.length <= 15 && /[+\s().-]/.test(value);
}

export function isValidCalendarDate(value: string, allowFuture = false): boolean {
  const normalized = value.trim();
  const isoMatch = /^(\d{4})-(\d{2})-(\d{2})$/.exec(normalized);
  if (isoMatch) {
    return isRealDate(Number(isoMatch[1]), Number(isoMatch[2]), Number(isoMatch[3]), allowFuture);
  }

  const numericMatch = /^(\d{1,2})[/-](\d{1,2})[/-](\d{2,4})$/.exec(normalized);
  if (numericMatch) {
    const first = Number(numericMatch[1]);
    const second = Number(numericMatch[2]);
    const year = normalizeYear(Number(numericMatch[3]), numericMatch[3]?.length ?? 4);
    return isRealDate(year, first, second, allowFuture) || isRealDate(year, second, first, allowFuture);
  }

  const textMatch = /^([A-Z][a-z]{2,8})\s+(\d{1,2}),?\s+(\d{4})$/i.exec(normalized);
  if (!textMatch) {
    return false;
  }

  const month = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"].indexOf(
    (textMatch[1] ?? "").slice(0, 3).toLowerCase()
  );
  return month >= 0 && isRealDate(Number(textMatch[3]), month + 1, Number(textMatch[2]), allowFuture);
}

function normalizeYear(year: number, digits: number): number {
  if (digits !== 2) {
    return year;
  }
  return year >= 50 ? 1900 + year : 2000 + year;
}

function isRealDate(year: number, month: number, day: number, allowFuture: boolean): boolean {
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const date = new Date(Date.UTC(year, month - 1, day));
  const now = new Date();
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day &&
    (allowFuture || date.getTime() <= today)
  );
}

export function isPrivateIpv4(value: string): boolean {
  if (!isIpv4(value)) {
    return false;
  }
  const parts = value.split(".").map(Number);
  const first = parts[0] as number;
  const second = parts[1] as number;
  return (
    first === 10 ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168) ||
    first === 127
  );
}

export function isIpv4(value: string): boolean {
  const parts = value.split(".").map(Number);
  return parts.length === 4 && parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255);
}

export function isLikelyIpv6(value: string): boolean {
  if (!value.includes(":") || value.split(":").length < 3 || value.length > 39) {
    return false;
  }

  return /^([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}$/i.test(value) && /[0-9a-f]/i.test(value);
}

export function isLikelyWebUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (url.protocol === "http:" || url.protocol === "https:") && url.hostname.includes(".");
  } catch {
    return false;
  }
}

export function isLikelyGeographicSubdivision(value: string): boolean {
  const trimmed = value.trim();
  return /^\d{5}(?:-\d{4})?$/.test(trimmed) || /^[A-Z][A-Z .'-]{1,40}$/i.test(trimmed);
}

export function isLikelyPersonName(value: string): boolean {
  const normalized = value.replace(/^Dr\.?\s+/i, "").trim();
  const parts = normalized.split(/\s+/);
  const placeholders = new Set(["first", "last", "full", "unknown", "example", "sample", "test"]);
  return (
    parts.length >= 2 &&
    parts.length <= 5 &&
    parts.every((part) => /^[A-Z][A-Z.'-]*$/i.test(part) && !placeholders.has(part.toLowerCase()))
  );
}

export function isValidVin(value: string): boolean {
  return /^[A-HJ-NPR-Z0-9]{17}$/i.test(value);
}

export function isLikelyLicensePlate(value: string): boolean {
  const compact = value.replace(/[-\s]/g, "");
  return compact.length >= 3 && compact.length <= 8 && /[A-Z]/i.test(compact) && /\d/.test(compact);
}

export function isLikelyDeviceIdentifier(value: string): boolean {
  const compact = value.replace(/[-_.:]/g, "");
  return compact.length >= 6 && compact.length <= 80 && /[A-Z]/i.test(compact) && /\d/.test(compact);
}

export function passesAbaRoutingChecksum(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  if (!/^\d{9}$/.test(digits)) {
    return false;
  }

  const weights = [3, 7, 1, 3, 7, 1, 3, 7, 1];
  const sum = digits.split("").reduce((total, digit, index) => total + Number(digit) * (weights[index] as number), 0);
  return sum !== 0 && sum % 10 === 0;
}

export function isValidIban(value: string): boolean {
  const normalized = value.replace(/\s|-/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(normalized)) {
    return false;
  }

  const rearranged = normalized.slice(4) + normalized.slice(0, 4);
  let remainder = 0;
  for (const char of rearranged) {
    const digits = /[A-Z]/.test(char) ? String(char.charCodeAt(0) - 55) : char;
    for (const digit of digits) {
      remainder = (remainder * 10 + Number(digit)) % 97;
    }
  }

  return remainder === 1;
}

export function isLikelySecretLiteral(value: string): boolean {
  const normalized = normalizeSecretLiteral(value);
  if (normalized.length < 8) {
    return false;
  }

  if (isPlaceholderSecretLiteral(normalized)) {
    return false;
  }

  return true;
}

function normalizeSecretLiteral(value: string): string {
  const trimmed = value.trim();
  return trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'")))
    ? trimmed.slice(1, -1).trim()
    : trimmed;
}

function isPlaceholderSecretLiteral(value: string): boolean {
  const decoded = decodeSecretLiteral(value).trim();
  const lower = decoded.toLowerCase();
  if (isTemplatePlaceholderSecret(decoded)) {
    return true;
  }

  const compact = lower.replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
  const alphanumeric = lower.replace(/[^a-z0-9]+/g, "");
  const placeholders = new Set([
    "password",
    "changeme",
    "change_me",
    "example",
    "sample",
    "placeholder",
    "undefined",
    "null",
    "none",
    "dummy",
    "redacted"
  ]);
  if (placeholders.has(compact) || /^x+$/.test(alphanumeric) || /^0+$/.test(alphanumeric)) {
    return true;
  }

  const parts = compact.split("_").filter(Boolean);
  return (
    parts.length > 0 &&
    (parts[0] === "your" ||
      parts[0] === "dummy" ||
      parts[0] === "redacted" ||
      parts[0] === "example" ||
      parts[0] === "sample" ||
      parts[0] === "placeholder" ||
      parts.at(-1) === "here") &&
    parts.every((part) =>
      [
        "your",
        "dummy",
        "redacted",
        "example",
        "sample",
        "placeholder",
        "here",
        "api",
        "key",
        "secret",
        "token",
        "value",
        "password",
        "auth",
        "access",
        "private",
        "client",
        "service",
        "session",
        "database",
        "db",
        "credential",
        "credentials"
      ].includes(part)
    )
  );
}

function decodeSecretLiteral(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function isTemplatePlaceholderSecret(value: string): boolean {
  const normalized = value.trim();
  const bareName = String.raw`[A-Z][A-Z0-9_]*(?:_(?:API|AUTH|ACCESS|REFRESH|SECRET|TOKEN|KEY|PASSWORD|PWD|CREDENTIAL|SESSION|DATABASE|DB|PRIVATE|CLIENT|SERVICE))*`;
  const genericSecretName = String.raw`(?:your[-_\s]*)?(?:api[-_\s]?key|secret|token|password|pwd|credential|session[-_\s]?token|database[-_\s]?password|db[-_\s]?password|private[-_\s]?key)(?:[-_\s]*(?:here|value))?`;

  return (
    new RegExp(String.raw`^\$\{${bareName}\}$`).test(normalized) ||
    new RegExp(String.raw`^\$${bareName}$`).test(normalized) ||
    new RegExp(String.raw`^\{\{${bareName}\}\}$`).test(normalized) ||
    new RegExp(String.raw`^<\s*${genericSecretName}\s*>$`, "i").test(normalized)
  );
}

export function isAzureStorageSasUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      /^[a-z0-9-]+\.(?:blob|dfs|file|queue|table)\.core\.(?:windows\.net|usgovcloudapi\.net|chinacloudapi\.cn|cloudapi\.de)$/i.test(
        url.hostname
      ) && hasAzureStorageSasParameters(url.searchParams)
    );
  } catch {
    return false;
  }
}

export function isAzureStorageSasToken(value: string): boolean {
  return hasAzureStorageSasParameters(new URLSearchParams(value.replace(/^\?/, "")));
}

function hasAzureStorageSasParameters(params: URLSearchParams): boolean {
  const signature = params.get("sig")?.trim() ?? "";
  const hasScope = ["sv", "se", "sp", "sr", "ss", "srt"].some((name) => params.has(name));
  return signature.length >= 16 && hasScope;
}

export function hasEmbeddedDatabasePassword(value: string): boolean {
  try {
    const url = new URL(value);
    return url.password.length > 0 && !isPlaceholderDatabaseCredential(url.username, url.password);
  } catch {
    return false;
  }
}

function isPlaceholderDatabaseCredential(username: string, password: string): boolean {
  const decodedUsername = decodeURIComponent(username).trim();
  const decodedPassword = decodeURIComponent(password).trim();
  const normalizedUsername = decodedUsername.toLowerCase();
  const normalizedPassword = decodedPassword.toLowerCase();
  if (isPlaceholderSecretLiteral(decodedPassword)) {
    return true;
  }
  if (
    normalizedUsername === normalizedPassword &&
    ["admin", "demo", "example", "postgres", "root", "test", "user"].includes(normalizedUsername)
  ) {
    return true;
  }
  return (
    (normalizedUsername === "user" && normalizedPassword === "password") ||
    (normalizedUsername === "example" && normalizedPassword === "example") ||
    (normalizedUsername === "root" && normalizedPassword === "password")
  );
}

export function isBasicAuthCredential(value: string): boolean {
  try {
    const decoded = atob(value);
    const separator = decoded.indexOf(":");
    if (separator <= 0 || separator === decoded.length - 1) {
      return false;
    }

    const username = decoded.slice(0, separator);
    const password = decoded.slice(separator + 1);
    return /^[\x20-\x7e]+$/.test(decoded) && username.trim().length > 0 && isLikelySecretLiteral(password);
  } catch {
    return false;
  }
}

export function countAlphaNumeric(value: string): number {
  return (value.match(/[a-z0-9]/gi) ?? []).length;
}

export function entropy(value: string): number {
  const chars = new Map<string, number>();
  for (const char of value) {
    chars.set(char, (chars.get(char) ?? 0) + 1);
  }

  return [...chars.values()].reduce((sum, count) => {
    const probability = count / value.length;
    return sum - probability * Math.log2(probability);
  }, 0);
}

export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function boundaryPattern(value: string): RegExp {
  return new RegExp(`(?<![A-Za-z0-9])${escapeRegExp(value)}(?![A-Za-z0-9])`, "gi");
}

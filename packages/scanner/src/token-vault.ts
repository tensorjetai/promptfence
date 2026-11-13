import type { FindingType, SerializedTokenMap } from "@promptfence/shared";
import { SECRET_FINDING_TYPES } from "./policy";

const TOKEN_PATTERN = /\[([A-Z0-9_]+_\d+)\]/g;

const CATEGORY_BY_TYPE: Partial<Record<FindingType, string>> = {
  email: "EMAIL",
  phone: "PHONE",
  ssn: "SSN",
  iban: "IBAN",
  custom_term: "CUSTOM",
  health_data: "HEALTH_DATA"
};

export class SessionTokenVault {
  private readonly rawToToken = new Map<string, string>();
  private readonly tokenToValue = new Map<string, string>();
  private readonly entries = new Map<string, { token: string; value: string; type: FindingType }>();
  private readonly counters = new Map<string, number>();

  constructor(private readonly maxEntries = 500) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError("maxEntries must be a positive integer.");
    }
  }

  tokenize(type: FindingType, rawValue: string): string | null {
    if (SECRET_FINDING_TYPES.has(type) || !rawValue.trim()) return null;

    const category = CATEGORY_BY_TYPE[type] ?? type.toUpperCase();
    const key = `${category}:${normalizeValue(type, rawValue)}`;
    const existing = this.rawToToken.get(key);
    if (existing) return existing;

    const next = (this.counters.get(category) ?? 0) + 1;
    this.counters.set(category, next);
    const token = `[${category}_${next}]`;
    this.rawToToken.set(key, token);
    this.tokenToValue.set(token, rawValue);
    this.entries.set(key, { token, value: rawValue, type });
    this.evictOldestIfNeeded();
    return token;
  }

  restore(token: string): string | undefined {
    return this.tokenToValue.get(token);
  }

  serialize(): SerializedTokenMap {
    return { entries: [...this.entries.values()].map((entry) => ({ ...entry })) };
  }

  clear(): void {
    this.rawToToken.clear();
    this.tokenToValue.clear();
    this.entries.clear();
    this.counters.clear();
  }

  private evictOldestIfNeeded(): void {
    while (this.entries.size > this.maxEntries) {
      const oldestKey = this.entries.keys().next().value as string | undefined;
      if (!oldestKey) return;
      const oldest = this.entries.get(oldestKey);
      this.entries.delete(oldestKey);
      this.rawToToken.delete(oldestKey);
      if (oldest) this.tokenToValue.delete(oldest.token);
    }
  }
}

export function rehydrateText(
  text: string,
  vault: SessionTokenVault
): { text: string; replacements: Array<{ token: string; restored: string }> } {
  const replacements: Array<{ token: string; restored: string }> = [];
  const restoredText = text.replace(TOKEN_PATTERN, (token) => {
    const restored = vault.restore(token);
    if (restored === undefined) return token;
    replacements.push({ token, restored });
    return restored;
  });

  return { text: restoredText, replacements };
}

function normalizeValue(type: FindingType, value: string): string {
  if (type === "phone" || type === "ssn") return value.replace(/\D/g, "");
  return value.trim().toLowerCase();
}

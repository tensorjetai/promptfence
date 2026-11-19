import type { FindingType, SerializedTokenMap, TokenVaultEntry } from "@promptfence/shared";
import { SECRET_FINDING_TYPES } from "./policy";

const TOKEN_PATTERN = /\[([A-Z0-9_]+_\d+)\]/g;
const PARSED_TOKEN_PATTERN = /^\[([A-Z0-9_]+)_(\d+)\]$/;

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
    if (existing) {
      const entry = this.entries.get(key);
      if (entry) {
        this.entries.delete(key);
        this.entries.set(key, entry);
      }
      return existing;
    }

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

  hydrate(serialized: SerializedTokenMap): void {
    if (!serialized || !Array.isArray(serialized.entries)) return;

    for (const entry of serialized.entries) {
      if (!isValidHydrateEntry(entry) || SECRET_FINDING_TYPES.has(entry.type)) {
        continue;
      }

      const parsed = PARSED_TOKEN_PATTERN.exec(entry.token);
      if (!parsed) continue;
      const category = CATEGORY_BY_TYPE[entry.type] ?? entry.type.toUpperCase();
      const parsedCategory = parsed[1];
      const parsedIndex = Number.parseInt(parsed[2] ?? "", 10);
      if (!parsedCategory || !Number.isInteger(parsedIndex) || parsedIndex < 1) {
        continue;
      }

      const key = `${category}:${normalizeValue(entry.type, entry.value)}`;
      const existingToken = this.rawToToken.get(key);
      if (existingToken) {
        if (!this.tokenToValue.has(entry.token)) {
          this.tokenToValue.set(entry.token, entry.value);
        }
        this.bumpCounter(category, parsedIndex);
        if (parsedCategory !== category) {
          this.bumpCounter(parsedCategory, parsedIndex);
        }
        continue;
      }

      const existingValue = this.tokenToValue.get(entry.token);
      if (
        existingValue !== undefined &&
        normalizeValue(entry.type, existingValue) !== normalizeValue(entry.type, entry.value)
      ) {
        this.bumpCounter(parsedCategory, parsedIndex);
        continue;
      }

      this.rawToToken.set(key, entry.token);
      this.tokenToValue.set(entry.token, entry.value);
      this.entries.set(key, { token: entry.token, value: entry.value, type: entry.type });
      this.bumpCounter(category, parsedIndex);
      if (parsedCategory !== category) {
        this.bumpCounter(parsedCategory, parsedIndex);
      }
      this.evictOldestIfNeeded();
    }
  }

  clone(): SessionTokenVault {
    const copy = new SessionTokenVault(this.maxEntries);
    for (const [key, token] of this.rawToToken) {
      copy.rawToToken.set(key, token);
    }
    for (const [token, value] of this.tokenToValue) {
      copy.tokenToValue.set(token, value);
    }
    for (const [key, entry] of this.entries) {
      copy.entries.set(key, { ...entry });
    }
    for (const [category, count] of this.counters) {
      copy.counters.set(category, count);
    }
    return copy;
  }

  deleteTokens(tokens: Iterable<string>): void {
    const targetSet = new Set(tokens);
    if (targetSet.size === 0) return;

    for (const token of targetSet) {
      this.tokenToValue.delete(token);
    }
    for (const [key, token] of this.rawToToken) {
      if (targetSet.has(token)) {
        this.rawToToken.delete(key);
      }
    }
    for (const [key, entry] of this.entries) {
      if (targetSet.has(entry.token)) {
        this.entries.delete(key);
      }
    }
  }

  clear(): void {
    this.rawToToken.clear();
    this.tokenToValue.clear();
    this.entries.clear();
    this.counters.clear();
  }

  private bumpCounter(category: string, index: number): void {
    const current = this.counters.get(category) ?? 0;
    if (index > current) {
      this.counters.set(category, index);
    }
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

function isValidHydrateEntry(entry: unknown): entry is TokenVaultEntry {
  if (!entry || typeof entry !== "object") return false;
  const candidate = entry as Partial<TokenVaultEntry>;
  return (
    typeof candidate.token === "string" &&
    typeof candidate.value === "string" &&
    candidate.value.trim().length > 0 &&
    typeof candidate.type === "string"
  );
}

function normalizeValue(type: FindingType, value: string): string {
  if (type === "phone" || type === "ssn") return value.replace(/\D/g, "");
  return value.trim().toLowerCase();
}

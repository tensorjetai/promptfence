import type { ScanFinding } from "@promptfence/shared";

const HEX_BYTES = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, "0"));

export function redactText(text: string, findings: ScanFinding[]): string {
  if (findings.length === 0) {
    return text;
  }

  const sorted = [...findings].sort((a, b) => a.start - b.start);
  const parts: string[] = [];
  let cursor = 0;
  for (const finding of sorted) {
    if (finding.start < cursor) {
      continue;
    }
    parts.push(text.slice(cursor, finding.start), finding.replacement);
    cursor = finding.end;
  }
  parts.push(text.slice(cursor));

  return parts.join("");
}

export async function hashContent(text: string): Promise<string> {
  const data = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digest);
  let hash = "";
  for (const byte of bytes) {
    hash += HEX_BYTES[byte];
  }
  return hash;
}

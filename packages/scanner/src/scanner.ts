import { FINDING_LABELS } from "@promptfence/shared";
import type { FindingType, ScanFinding, ScanResult, TeamPolicy } from "@promptfence/shared";
import { CONTEXT_DETECTORS, CONTEXT_VALUE_DETECTORS, DETECTORS, type Detector } from "./detectors";
import { redactText } from "./redaction";
import { SessionTokenVault } from "./token-vault";
import { SECRET_FINDING_TYPES } from "./policy";
import {
  boundaryPattern,
  entropy,
  escapeRegExp,
  hasDeviceIdentifierLabelBefore,
  isLikelySecretLiteral,
  passesLuhn
} from "./validators";

const CONTEXT_TERM_DETECTORS = CONTEXT_DETECTORS.flatMap((detector) =>
  detector.terms.map((term) => ({
    type: detector.type,
    severity: detector.severity,
    replacement: detector.replacement,
    pattern: new RegExp(`\\b${escapeRegExp(term)}\\b`, "gi")
  }))
);

export function scanText(
  text: string,
  policy?: Pick<TeamPolicy, "customTerms">,
  options: { vault?: SessionTokenVault } = {}
): ScanResult {
  const findings: ScanFinding[] = [];

  for (const detector of DETECTORS) {
    addRegexFindings(text, detector, findings);
  }

  for (const detector of CONTEXT_TERM_DETECTORS) {
    addTermFindings(text, detector, findings);
  }

  for (const detector of CONTEXT_VALUE_DETECTORS) {
    addRegexFindings(text, detector, findings);
  }

  addCustomTermFindings(text, policy?.customTerms ?? [], findings);
  addEntropyFindings(text, findings);

  const deduped = dedupeOverlaps(findings);
  if (options.vault) {
    for (const finding of deduped) {
      if (SECRET_FINDING_TYPES.has(finding.type)) continue;
      const token = options.vault.tokenize(finding.type, finding.match);
      if (token) {
        finding.replacement = token;
        finding.reversible = true;
      }
    }
  }
  const riskScore = scoreFindings(deduped);
  const findingTypes = [...new Set(deduped.map((finding) => finding.type))];
  const redactedText = redactText(text, deduped);

  return {
    riskScore,
    findings: deduped,
    findingTypes,
    redactedText,
    summary: summarize(findingTypes, deduped.length)
  };
}

function addRegexFindings(text: string, detector: Detector, findings: ScanFinding[]): void {
  for (const match of text.matchAll(detector.pattern)) {
    const value = detector.valueGroup ? match[detector.valueGroup] : match[0];
    if (!value) {
      continue;
    }
    const fullMatch = match[0];
    const fullStart = match.index ?? 0;
    const valueOffset = detector.valueGroup ? fullMatch.indexOf(value) : 0;
    const start = fullStart + Math.max(0, valueOffset);

    if (detector.type === "credit_card" && (!passesLuhn(value) || hasDeviceIdentifierLabelBefore(text, start))) {
      continue;
    }

    if (detector.type === "email" && isUrlCredentialPasswordSegment(text, start)) {
      continue;
    }

    if (detector.validate && !detector.validate(value)) {
      continue;
    }

    findings.push(
      toFinding(text, detector.type, detector.severity, start, start + value.length, value, detector.replacement)
    );
  }
}

function isUrlCredentialPasswordSegment(text: string, start: number): boolean {
  const prefix = text.slice(Math.max(0, start - 256), start);
  const boundaryIndex = Math.max(
    prefix.lastIndexOf(" "),
    prefix.lastIndexOf("\n"),
    prefix.lastIndexOf("\t"),
    prefix.lastIndexOf('"'),
    prefix.lastIndexOf("'"),
    prefix.lastIndexOf("<"),
    prefix.lastIndexOf(">")
  );
  const segment = prefix.slice(boundaryIndex + 1);

  return /\b[a-z][a-z0-9+.-]*:\/\/[^/?#\s"'<>@]*:[^/?#\s"'<>@]*$/i.test(segment);
}

function addTermFindings(
  text: string,
  detector: { type: FindingType; severity: ScanFinding["severity"]; replacement: string; pattern: RegExp },
  findings: ScanFinding[]
): void {
  for (const match of text.matchAll(detector.pattern)) {
    const value = match[0];
    const start = match.index ?? 0;
    findings.push(
      toFinding(text, detector.type, detector.severity, start, start + value.length, value, detector.replacement)
    );
  }
}

function addCustomTermFindings(text: string, customTerms: string[], findings: ScanFinding[]): void {
  for (const term of customTerms.filter((item) => item.trim().length >= 3)) {
    const pattern = boundaryPattern(term.trim());
    for (const match of text.matchAll(pattern)) {
      const value = match[0];
      const start = match.index ?? 0;
      findings.push(toFinding(text, "custom_term", "medium", start, start + value.length, value, "[SENSITIVE_TERM]"));
    }
  }
}

function addEntropyFindings(text: string, findings: ScanFinding[]): void {
  const tokenPattern = /\b[A-Za-z0-9_./+=-]{28,}\b/g;

  for (const match of text.matchAll(tokenPattern)) {
    const value = match[0];
    const start = match.index ?? 0;
    if (/=.+/.test(value.replace(/={1,2}$/, ""))) {
      continue;
    }
    if (
      isLikelySecretLiteral(value) &&
      entropy(value) >= 4.2 &&
      /[A-Z]/.test(value) &&
      /[a-z]/.test(value) &&
      /\d/.test(value)
    ) {
      findings.push(toFinding(text, "high_entropy_secret", "critical", start, start + value.length, value, "[SECRET]"));
    }
  }
}

function toFinding(
  text: string,
  type: FindingType,
  severity: ScanFinding["severity"],
  start: number,
  end: number,
  match: string,
  replacement: string
): ScanFinding {
  return {
    id: `${type}:${start}:${end}`,
    type,
    label: FINDING_LABELS[type],
    severity,
    start,
    end,
    match,
    replacement,
    context: text.slice(Math.max(0, start - 24), Math.min(text.length, end + 24))
  };
}

function dedupeOverlaps(findings: ScanFinding[]): ScanFinding[] {
  const severityRank = { low: 1, medium: 2, high: 3, critical: 4 };
  const sorted = [...findings].sort((a, b) => {
    const rankDiff = severityRank[b.severity] - severityRank[a.severity];
    return rankDiff || a.start - b.start || b.end - b.start - (a.end - a.start);
  });
  const kept: ScanFinding[] = [];

  for (const finding of sorted) {
    if (!kept.some((item) => rangesOverlap(item.start, item.end, finding.start, finding.end))) {
      kept.push(finding);
    }
  }

  return kept.sort((a, b) => a.start - b.start);
}

function rangesOverlap(aStart: number, aEnd: number, bStart: number, bEnd: number): boolean {
  return aStart < bEnd && bStart < aEnd;
}

function scoreFindings(findings: ScanFinding[]): number {
  const weights = { low: 5, medium: 18, high: 32, critical: 50 };
  return Math.min(
    100,
    findings.reduce((score, finding) => score + weights[finding.severity], 0)
  );
}

function summarize(types: FindingType[], count: number): string {
  if (count === 0) {
    return "No sensitive data detected.";
  }

  return `${count} finding${count === 1 ? "" : "s"} across ${types.join(", ")}.`;
}

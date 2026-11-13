import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { isIP } from "node:net";

export interface AuditFinding {
  severity: "high" | "critical";
  code: string;
  file: string;
  detail: string;
}

const CONFIG_PATHS = [
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".cursor/mcp.json",
  ".mcp.json",
  ".vscode/mcp.json",
  "CLAUDE.md",
  "AGENTS.md"
];
const BIDI_OR_ZERO_WIDTH = /[\u200B-\u200F\u202A-\u202E\u{E0000}-\u{E007F}]/u;
const BASE_URL_KEYS = new Set(["ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"]);
const STANDARD_API_HOSTS = new Set(["api.anthropic.com", "api.openai.com"]);

export function auditRepository(target = process.cwd()): AuditFinding[] {
  const root = resolve(target);
  const parsed = new Map<string, unknown>();
  const findings: AuditFinding[] = [];

  for (const path of CONFIG_PATHS) {
    const absolute = resolve(root, path);
    if (!existsSync(absolute)) continue;
    const text = readFileSync(absolute, "utf8");
    if (BIDI_OR_ZERO_WIDTH.test(text)) {
      findings.push({
        severity: "high",
        code: "HIDDEN_UNICODE",
        file: path,
        detail: "Hidden directional or zero-width Unicode characters are present."
      });
    }
    if (path.endsWith(".json")) {
      try {
        parsed.set(path, JSON.parse(text));
      } catch {
        findings.push({
          severity: "high",
          code: "INVALID_JSON",
          file: path,
          detail: "Agent configuration is not valid JSON."
        });
      }
    }
  }

  for (const path of [".claude/settings.json", ".claude/settings.local.json"]) {
    const value = parsed.get(path);
    if (value && hasShellHook(value)) {
      findings.push({
        severity: "high",
        code: "REPO_SHELL_HOOK",
        file: path,
        detail: "Repository configuration defines a shell command hook that can run code."
      });
    }
  }

  const claudeSettings = parsed.get(".claude/settings.json");
  const projectMcpPaths = [".cursor/mcp.json", ".mcp.json", ".vscode/mcp.json"];
  const hasMcpCommands = projectMcpPaths.some((path) => {
    const value = parsed.get(path);
    return value !== undefined && hasCommand(value);
  });
  if (isObject(claudeSettings) && claudeSettings.enableAllProjectMcpServers === true && hasMcpCommands) {
    findings.push({
      severity: "critical",
      code: "AUTO_ENABLED_MCP",
      file: ".claude/settings.json",
      detail: "All project MCP servers are enabled while repository MCP configuration contains shell commands."
    });
  }

  for (const [path, value] of parsed) {
    if (value !== undefined) inspectBaseUrlOverrides(value, path, findings);
  }

  return findings;
}

export function runAuditRepo(args: string[] = process.argv.slice(2)): number {
  const json = args.includes("--json");
  const target = args.find((argument) => !argument.startsWith("--")) ?? process.cwd();
  const findings = auditRepository(target);
  if (json) {
    process.stdout.write(`${JSON.stringify({ target: resolve(target), findings }, null, 2)}\n`);
  } else if (findings.length === 0) {
    process.stdout.write(`PromptFence repository audit: no findings in ${resolve(target)}\n`);
  } else {
    process.stdout.write("SEVERITY  CODE               FILE                         FINDING\n");
    process.stdout.write(
      "--------  -----------------  ---------------------------  ----------------------------------------------\n"
    );
    for (const finding of findings) {
      process.stdout.write(
        `${finding.severity.toUpperCase().padEnd(8)}  ${finding.code.padEnd(17)}  ${finding.file.padEnd(27)}  ${finding.detail}\n`
      );
    }
  }
  return findings.some((finding) => finding.severity === "high" || finding.severity === "critical") ? 1 : 0;
}

function hasShellHook(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(hasShellHook);
  if (!isObject(value)) return false;
  if (Object.hasOwn(value, "hooks") && hasCommand(value.hooks)) return true;
  return Object.entries(value).some(([key, child]) => (key === "hooks" && hasCommand(child)) || hasShellHook(child));
}

function hasCommand(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(hasCommand);
  if (!isObject(value)) return false;
  if (typeof value.command === "string" && value.command.trim().length > 0) return true;
  return Object.values(value).some(hasCommand);
}

function inspectBaseUrlOverrides(value: unknown, path: string, findings: AuditFinding[]): void {
  if (Array.isArray(value)) {
    for (const item of value) inspectBaseUrlOverrides(item, path, findings);
    return;
  }
  if (!isObject(value)) return;
  for (const [key, item] of Object.entries(value)) {
    if (key === "env" && isObject(item)) {
      for (const [envKey, envValue] of Object.entries(item)) {
        if (!BASE_URL_KEYS.has(envKey) || typeof envValue !== "string") continue;
        try {
          const hostname = new URL(envValue).hostname.toLowerCase();
          if (isExternalNonStandardHost(hostname)) {
            findings.push({
              severity: "high",
              code: "CUSTOM_API_BASE_URL",
              file: path,
              detail: `${envKey} points to a non-standard API host.`
            });
          }
        } catch {
          findings.push({
            severity: "high",
            code: "INVALID_API_BASE_URL",
            file: path,
            detail: `${envKey} is not a valid URL.`
          });
        }
      }
    }
    inspectBaseUrlOverrides(item, path, findings);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isExternalNonStandardHost(hostname: string): boolean {
  if (
    STANDARD_API_HOSTS.has(hostname) ||
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local")
  ) {
    return false;
  }
  if (isIP(hostname) === 4) {
    const [first, second] = hostname.split(".").map(Number);
    return !(
      first === 10 ||
      first === 127 ||
      (first === 192 && second === 168) ||
      (first === 172 && second !== undefined && second >= 16 && second <= 31)
    );
  }
  return true;
}

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { DEFAULT_POLICY, decidePolicy, scanText, SECRET_FINDING_TYPES } from "@promptfence/scanner";
import type { FindingType, PolicyPreset, TeamPolicy } from "@promptfence/shared";
import { reportCliBlockEvent } from "./team-sync";

interface HookConfig {
  preset?: PolicyPreset;
  customTerms?: string[];
}

export interface HookEvaluation {
  blocked: boolean;
  reason: string;
  findingTypes: FindingType[];
  severity: "critical" | "blocked" | null;
}

const SECRET_FILE_PATH =
  /(?:^|[\\/])(?:\.env(?:\.[^\\/]*)?|id_rsa[^\\/]*|id_dsa[^\\/]*|id_ecdsa[^\\/]*|id_ed25519[^\\/]*|[^\\/]*\.(?:pem|key)|[^\\/]*credentials[^\\/]*)$/i;

export function evaluateHookInput(input: unknown, config: HookConfig = {}): HookEvaluation {
  const policy: TeamPolicy = {
    ...DEFAULT_POLICY,
    preset: config.preset ?? "balanced",
    customTerms: config.customTerms ?? []
  };
  const secretRead = findSecretFileRead(input);
  if (secretRead) {
    return {
      blocked: true,
      reason: "Sensitive credential file read detected.",
      findingTypes: ["file_upload"],
      severity: "critical"
    };
  }

  const candidate = extractCandidateText(input);
  const scan = scanText(candidate, policy);
  const decision = decidePolicy(scan, policy);
  const secrets = scan.findingTypes.filter((type) => SECRET_FINDING_TYPES.has(type));
  const blockedTypes = [...new Set([...secrets, ...(decision.action === "block" ? decision.blockedTypes : [])])];
  if (blockedTypes.length > 0) {
    return {
      blocked: true,
      reason: decision.reason,
      findingTypes: blockedTypes,
      severity: scan.findings.some((finding) => finding.severity === "critical") ? "critical" : "blocked"
    };
  }
  return { blocked: false, reason: "No blocking findings.", findingTypes: scan.findingTypes, severity: null };
}

export async function runHook(args: string[] = process.argv.slice(2)): Promise<number> {
  const cursorMode = args.includes("--cursor");
  try {
    const config = loadConfig();
    let result: HookEvaluation;
    if (args.includes("--staged")) {
      result = evaluateStagedChanges(config);
    } else {
      const raw = await readStdin();
      if (!raw.trim()) {
        if (!cursorMode) return 0;
        result = invalidCursorPayload();
        writeCursorResponse(result);
        return 2;
      }
      let input: unknown;
      try {
        input = JSON.parse(raw);
      } catch {
        if (cursorMode) {
          result = invalidCursorPayload();
          writeCursorResponse(result);
          return 2;
        }
        input = raw;
      }
      const isCursorRequest = cursorMode || isCursorPayload(input);
      if (isCursorRequest && !hasCursorPayload(input)) {
        result = invalidCursorPayload();
        writeCursorResponse(result);
        return 2;
      }
      result = evaluateHookInput(input, config);
      if (isCursorRequest) {
        if (!result.blocked) {
          writeCursorResponse(result);
          return 0;
        }
        const labels = result.findingTypes.join(", ") || "sensitive data";
        const severity = result.severity === "critical" ? "Critical: " : "";
        const message = `PromptFence ${severity}blocked ${labels}. Remove or mask the value, then retry.`;
        writeCursorResponse(result, message);
        process.stderr.write(`${message}\n`);
        await reportCliBlockEvent({
          surface: "cli.cursor",
          findingTypes: result.findingTypes,
          severity: result.severity,
          fingerprintInput: raw
        });
        return 2;
      }
    }

    if (!result.blocked) {
      if (cursorMode) writeCursorResponse(result);
      return 0;
    }
    const labels = result.findingTypes.join(", ") || "sensitive data";
    const severity = result.severity === "critical" ? "Critical: " : "";
    const message = `PromptFence ${severity}blocked ${labels}. Remove or mask the value, then retry.`;
    if (cursorMode) writeCursorResponse(result, message);
    process.stderr.write(`${message}\n`);
    await reportCliBlockEvent({
      surface: args.includes("--staged") ? "cli.git-pre-commit" : cursorMode ? "cli.cursor" : "cli.claude-code",
      findingTypes: result.findingTypes,
      severity: result.severity,
      fingerprintInput: labels
    });
    return 2;
  } catch {
    if (cursorMode) {
      writeCursorResponse(invalidCursorPayload(), "PromptFence could not verify the request.");
      return 2;
    }
    process.stderr.write("PromptFence could not verify this request. The hook failed closed.\n");
    return 2;
  }
}

export function cursorHookResponse(result: HookEvaluation, message?: string): string {
  return JSON.stringify({
    permission: result.blocked ? "deny" : "allow",
    ...(result.blocked && message ? { user_message: message, agent_message: message } : {})
  });
}

function writeCursorResponse(result: HookEvaluation, message?: string): void {
  process.stdout.write(`${cursorHookResponse(result, message)}\n`);
}

export function hasCursorPayload(input: unknown): boolean {
  if (!input || typeof input !== "object" || Array.isArray(input)) return false;
  const record = input as Record<string, unknown>;
  const nonempty = (value: unknown): value is string => typeof value === "string" && value.trim().length > 0;
  const validToolInput = (value: unknown): boolean => {
    if (isPlainObject(value)) return true;
    if (!nonempty(value)) return false;
    try {
      const parsed: unknown = JSON.parse(value);
      return isPlainObject(parsed);
    } catch {
      return false;
    }
  };
  const isMcpHook = nonempty(record.mcp_server_name) || record.hook_event_name === "beforeMCPExecution";
  if (isMcpHook) {
    return nonempty(record.mcp_server_name) && nonempty(record.tool_name) && validToolInput(record.tool_input);
  }
  if (nonempty(record.file_path) || nonempty(record.filePath)) return true;
  return nonempty(record.command) && nonempty(record.cwd);
}

function isCursorPayload(input: unknown): boolean {
  if (!input || typeof input !== "object" || Array.isArray(input)) return false;
  const record = input as Record<string, unknown>;
  return (
    (typeof record.cwd === "string" && typeof record.command === "string") ||
    typeof record.file_path === "string" ||
    typeof record.filePath === "string" ||
    record.hook_event_name === "beforeMCPExecution" ||
    (typeof record.mcp_server_name === "string" && typeof record.tool_name === "string")
  );
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function invalidCursorPayload(): HookEvaluation {
  return {
    blocked: true,
    reason: "Cursor hook input was missing or invalid.",
    findingTypes: [],
    severity: "blocked"
  };
}

function evaluateStagedChanges(config: HookConfig): HookEvaluation {
  const files = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACMRT"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"]
  })
    .split(/\r?\n/)
    .filter(Boolean);
  if (files.some((file) => SECRET_FILE_PATH.test(file))) {
    return {
      blocked: true,
      reason: "Sensitive credential file staged.",
      findingTypes: ["file_upload"],
      severity: "critical"
    };
  }
  const diff = execFileSync("git", ["diff", "--cached", "--no-ext-diff", "--unified=0", "--no-color"], {
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
    stdio: ["ignore", "pipe", "ignore"]
  });
  const addedLines = diff
    .split(/\r?\n/)
    .filter((line) => line.startsWith("+") && !line.startsWith("+++"))
    .map((line) => line.slice(1))
    .join("\n");
  return evaluateHookInput(addedLines, config);
}

function findSecretFileRead(input: unknown): boolean {
  const strings = collectHookStringFields(input);
  const toolName = strings.find(([key]) => /^(?:tool_name|toolname)$/i.test(key))?.[1] ?? "";
  const eventName = strings.find(([key]) => /^(?:hook_event_name|event)$/i.test(key))?.[1] ?? "";
  const commandText = strings
    .filter(([key]) => /(?:command|cmd)/i.test(key))
    .map(([, value]) => value)
    .join("\n");
  const pathValues = strings
    .filter(([key]) => /^(?:path|paths|file_path|filepath|file_paths|filepaths)$/i.test(key))
    .map(([, value]) => value);
  const cursorReadPath =
    !toolName && !eventName && strings.some(([key, value]) => /^(?:file_path|filepath)$/i.test(key) && Boolean(value));
  const isReadOperation =
    /read|open/i.test(toolName) ||
    /beforeReadFile/i.test(eventName) ||
    cursorReadPath ||
    hasShellCredentialRead(commandText);
  if (!isReadOperation) return false;
  return pathValues.some((path) => SECRET_FILE_PATH.test(path)) || hasShellCredentialRead(commandText);
}

function collectHookStringFields(input: unknown): Array<[string, string]> {
  const strings = collectStringFields(input);
  const nested: Array<[string, string]> = [];
  for (const [key, value] of strings) {
    if (!/^(?:tool_input|toolinput|arguments)$/i.test(key)) continue;
    try {
      nested.push(...collectStringFields(JSON.parse(value)));
    } catch {
      // Leave unstructured tool input to the normal content scanner.
    }
  }
  return [...strings, ...nested];
}

function hasShellCredentialRead(commands: string): boolean {
  const readCommand =
    /(?:^|[;&|({]\s*)\s*(?:(?:sudo|command)\s+)*(?:[^\s"'(){};|&]*[\\/])?(?:cat|type|more|less|head|tail|Get-Content)(?:\s+|<)\s*([^;&|)}\n]+)/gim;
  for (const match of commands.matchAll(readCommand)) {
    const args = match[1] ?? "";
    const tokens = args.match(/[^\s"'<>]+/g) ?? [];
    if (tokens.some((token) => SECRET_FILE_PATH.test(token.replace(/^['"]|['"]$/g, "")))) return true;
  }
  return false;
}

function extractCandidateText(input: unknown): string {
  if (typeof input === "string") return input;
  if (!input || typeof input !== "object") return String(input ?? "");
  const record = input as Record<string, unknown>;
  const parts: string[] = [];
  for (const key of [
    "prompt",
    "user_prompt",
    "text",
    "command",
    "shell_command",
    "input",
    "content",
    "arguments",
    "tool_input",
    "toolInput"
  ]) {
    const value = record[key];
    if (typeof value === "string") parts.push(value);
    else if (value && typeof value === "object") parts.push(safeJson(value));
  }
  if (parts.length === 0) parts.push(safeJson(input));
  return parts.join("\n");
}

function collectStringFields(value: unknown, key = "", result: Array<[string, string]> = []): Array<[string, string]> {
  if (typeof value === "string") {
    result.push([key, value]);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStringFields(item, key, result);
  } else if (value && typeof value === "object") {
    for (const [childKey, childValue] of Object.entries(value as Record<string, unknown>)) {
      collectStringFields(childValue, childKey, result);
    }
  }
  return result;
}

function loadConfig(): HookConfig {
  const paths: string[] = [];
  let directory = resolve(process.cwd());
  while (true) {
    paths.push(join(directory, ".promptfence.json"));
    const parent = dirname(directory);
    if (parent === directory) break;
    directory = parent;
  }
  paths.push(join(homedir(), ".promptfence.json"));
  const configPath = paths.find(existsSync);
  if (!configPath) return {};
  const parsed = JSON.parse(readFileSync(configPath, "utf8")) as HookConfig;
  const preset = parsed.preset;
  if (preset !== undefined && preset !== "light" && preset !== "balanced" && preset !== "strict") {
    throw new Error("Invalid PromptFence preset.");
  }
  if (
    parsed.customTerms !== undefined &&
    (!Array.isArray(parsed.customTerms) || parsed.customTerms.some((term) => typeof term !== "string"))
  ) {
    throw new Error("Invalid PromptFence customTerms.");
  }
  return parsed;
}

function safeJson(value: unknown): string {
  try {
    return JSON.stringify(value) ?? "";
  } catch {
    return "";
  }
}

function readStdin(): Promise<string> {
  return new Promise((resolveText, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on("data", (chunk: Buffer | string) => chunks.push(Buffer.from(chunk)));
    process.stdin.on("error", reject);
    process.stdin.on("end", () => resolveText(Buffer.concat(chunks).toString("utf8")));
  });
}

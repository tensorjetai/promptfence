import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { FindingType, PolicyPreset } from "@promptfence/shared";

export interface TeamSyncCredentials {
  apiUrl: string;
  token: string;
  syncedAt?: string;
}

export interface SyncedPolicyPayload {
  preset?: PolicyPreset;
  customTerms?: string[];
}

const DEFAULT_API_URL = "https://promptfence.tensorjetai.com";

export function normalizeTeamApiUrl(rawUrl?: string): string {
  const value = (rawUrl?.trim() || DEFAULT_API_URL).replace(/\/+$/, "");
  const parsed = new URL(value);
  if (parsed.protocol !== "https:" && parsed.hostname !== "localhost" && parsed.hostname !== "127.0.0.1") {
    throw new Error("Team API URL must use https:// (or localhost for local development).");
  }
  return parsed.origin;
}

export function findTeamCredentials(startDir = process.cwd()): TeamSyncCredentials | null {
  let directory = resolve(startDir);
  while (true) {
    const candidate = join(directory, ".promptfence-team.json");
    if (existsSync(candidate)) {
      try {
        const parsed = JSON.parse(readFileSync(candidate, "utf8")) as Partial<TeamSyncCredentials>;
        if (typeof parsed.apiUrl === "string" && typeof parsed.token === "string" && parsed.token.trim()) {
          return { apiUrl: parsed.apiUrl, token: parsed.token.trim(), syncedAt: parsed.syncedAt };
        }
      } catch {
        return null;
      }
    }
    const parent = dirname(directory);
    if (parent === directory) break;
    directory = parent;
  }
  return null;
}

function ensureGitExclude(projectDir: string, entry: string): void {
  const gitInfoDir = join(projectDir, ".git", "info");
  const excludeFile = join(gitInfoDir, "exclude");
  if (!existsSync(join(projectDir, ".git"))) return;
  mkdirSync(gitInfoDir, { recursive: true });
  const existing = existsSync(excludeFile) ? readFileSync(excludeFile, "utf8") : "";
  const lines = existing.split(/\r?\n/);
  if (!lines.includes(entry)) {
    const next = existing && !existing.endsWith("\n") ? `${existing}\n${entry}\n` : `${existing}${entry}\n`;
    writeFileSync(excludeFile, next, "utf8");
  }
}

export function parseSyncArgs(args: string[]): { token?: string; url?: string; projectDir: string } {
  let token: string | undefined;
  let url: string | undefined;
  let projectDir = process.cwd();

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--token" && args[i + 1]) {
      token = args[++i];
    } else if (arg?.startsWith("--token=")) {
      token = arg.slice("--token=".length);
    } else if (arg === "--url" && args[i + 1]) {
      url = args[++i];
    } else if (arg?.startsWith("--url=")) {
      url = arg.slice("--url=".length);
    } else if (arg === "--project" && args[i + 1]) {
      projectDir = resolve(args[++i]!);
    }
  }

  return { token: token?.trim(), url: url?.trim(), projectDir };
}

export async function runSync(
  args: string[] = process.argv.slice(2),
  fetchFn: typeof fetch = fetch
): Promise<number> {
  const parsed = parseSyncArgs(args);
  const existing = findTeamCredentials(parsed.projectDir);
  const token = parsed.token || existing?.token;
  if (!token) {
    process.stderr.write(
      "Missing team token. Pass `--token <install-token>` from PromptFence Dashboard -> Users.\n"
    );
    return 1;
  }

  const apiUrl = normalizeTeamApiUrl(parsed.url || existing?.apiUrl);
  const response = await fetchFn(`${apiUrl}/api/extension/policy`, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/json"
    },
    signal: AbortSignal.timeout(5000)
  });

  if (!response.ok) {
    process.stderr.write(`PromptFence team policy sync failed (HTTP ${response.status}).\n`);
    return 1;
  }

  const data = (await response.json()) as { policy?: SyncedPolicyPayload };
  const policy = data.policy;
  if (!policy) {
    process.stderr.write("PromptFence team policy response was empty.\n");
    return 1;
  }

  const policyPath = join(parsed.projectDir, ".promptfence.json");
  const currentConfig = existsSync(policyPath)
    ? (JSON.parse(readFileSync(policyPath, "utf8")) as Record<string, unknown>)
    : {};
  const nextConfig = {
    ...currentConfig,
    ...(policy.preset ? { preset: policy.preset } : {}),
    ...(Array.isArray(policy.customTerms) ? { customTerms: policy.customTerms } : {})
  };
  writeFileSync(policyPath, `${JSON.stringify(nextConfig, null, 2)}\n`, "utf8");

  const credentialsPath = join(parsed.projectDir, ".promptfence-team.json");
  writeFileSync(
    credentialsPath,
    `${JSON.stringify({ apiUrl, token, syncedAt: new Date().toISOString() }, null, 2)}\n`,
    { encoding: "utf8", mode: 0o600 }
  );
  ensureGitExclude(parsed.projectDir, ".promptfence-team.json");

  process.stdout.write(
    `Synced PromptFence team policy (${policy.preset ?? "balanced"}, ${(policy.customTerms ?? []).length} custom terms) -> ${policyPath}\n`
  );
  return 0;
}

export async function reportCliBlockEvent(
  params: {
    surface: "cli.claude-code" | "cli.cursor" | "cli.git-pre-commit";
    findingTypes: FindingType[];
    severity: "critical" | "blocked" | null;
    fingerprintInput: string;
  },
  fetchFn: typeof fetch = fetch
): Promise<void> {
  const credentials = findTeamCredentials();
  if (!credentials) return;

  const contentHash = createHash("sha256")
    .update(`${params.surface}:${params.findingTypes.join(",")}:${params.fingerprintInput.length}`)
    .digest("hex");
  const labels = params.findingTypes.join(", ") || "sensitive_data";

  try {
    await fetchFn(`${credentials.apiUrl}/api/extension/events`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${credentials.token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        toolDomain: params.surface,
        action: "block",
        riskScore: params.severity === "critical" ? 95 : 75,
        findingTypes: params.findingTypes,
        findingCount: Math.max(1, params.findingTypes.length),
        contentHash,
        sampleRedactedText: `Blocked locally via ${params.surface}: ${labels}`
      }),
      signal: AbortSignal.timeout(1200)
    });
  } catch {
    // Telemetry is strictly best-effort; never interrupt local fail-closed CLI enforcement.
  }
}

import { mkdtempSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { findTeamCredentials, normalizeTeamApiUrl, reportCliBlockEvent, runSync } from "./team-sync";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("CLI team sync and metadata telemetry", () => {
  it("rejects insecure non-localhost HTTP team URLs", () => {
    expect(normalizeTeamApiUrl("https://promptfence.tensorjetai.com/")).toBe("https://promptfence.tensorjetai.com");
    expect(normalizeTeamApiUrl("http://localhost:3000")).toBe("http://localhost:3000");
    expect(() => normalizeTeamApiUrl("http://evil.example.com")).toThrow();
  });

  it("writes synced customTerms to .promptfence.json, hides credentials in git exclude, and sends hash telemetry", async () => {
    const repoDir = mkdtempSync(join(tmpdir(), "pf-sync-"));
    tempDirs.push(repoDir);
    mkdirSync(join(repoDir, ".git"), { recursive: true });

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/extension/policy")) {
        return new Response(
          JSON.stringify({
            policy: { preset: "strict", customTerms: ["project-aurora", "internal-vault-token"] }
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ stored: true }), { status: 201 });
    }) as unknown as typeof fetch;

    const code = await runSync(
      ["--token", "pf_tok_demo123", "--url", "https://promptfence.tensorjetai.com", "--project", repoDir],
      fetchMock
    );
    expect(code).toBe(0);

    const policyFile = JSON.parse(readFileSync(join(repoDir, ".promptfence.json"), "utf8")) as {
      preset: string;
      customTerms: string[];
    };
    expect(policyFile.preset).toBe("strict");
    expect(policyFile.customTerms).toEqual(["project-aurora", "internal-vault-token"]);

    const exclude = readFileSync(join(repoDir, ".git", "info", "exclude"), "utf8");
    expect(exclude).toContain(".promptfence-team.json");

    expect(findTeamCredentials(repoDir)).toMatchObject({
      apiUrl: "https://promptfence.tensorjetai.com",
      token: "pf_tok_demo123"
    });

    const originalCwd = process.cwd();
    try {
      process.chdir(repoDir);
      await reportCliBlockEvent(
        {
          surface: "cli.claude-code",
          findingTypes: ["api_key"],
          severity: "critical",
          fingerprintInput: "raw-secret-never-sent"
        },
        fetchMock
      );
    } finally {
      process.chdir(originalCwd);
    }

    const postCall = (fetchMock as unknown as { mock: { calls: unknown[][] } }).mock.calls[1]!;
    expect(String(postCall[0])).toBe("https://promptfence.tensorjetai.com/api/extension/events");
    const bodyText = String((postCall[1] as { body: string }).body);
    expect(bodyText).not.toContain("raw-secret-never-sent");
    expect(bodyText).toContain("cli.claude-code");
  });
});

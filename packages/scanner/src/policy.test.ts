import { DEFAULT_AI_TOOL_DOMAINS } from "@promptfence/shared";
import { describe, expect, it } from "vitest";
import { DEFAULT_POLICY } from "./policy";

describe("default policy", () => {
  it("does not ship demo organization terms into real browser scans", () => {
    expect(DEFAULT_POLICY.customTerms).toEqual([]);
  });

  it("uses the shared supported AI tool domain list", () => {
    expect(DEFAULT_POLICY.toolDomains).toEqual(DEFAULT_AI_TOOL_DOMAINS);
    expect(DEFAULT_POLICY.toolDomains).toEqual(
      expect.arrayContaining([
        "chatgpt.com",
        "platform.openai.com",
        "claude.ai",
        "platform.claude.com",
        "console.anthropic.com",
        "gemini.google.com",
        "aistudio.google.com",
        "notebooklm.google.com",
        "perplexity.ai",
        "copilot.microsoft.com",
        "copilot.cloud.microsoft",
        "m365.cloud.microsoft",
        "grok.com",
        "chat.deepseek.com",
        "poe.com",
        "chat.mistral.ai",
        "meta.ai",
        "www.meta.ai",
        "you.com",
        "duck.ai",
        "huggingface.co",
        "pi.ai"
      ])
    );
  });
});

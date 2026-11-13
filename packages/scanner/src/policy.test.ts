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
        "claude.ai",
        "gemini.google.com",
        "perplexity.ai",
        "copilot.microsoft.com",
        "grok.com",
        "chat.deepseek.com",
        "poe.com",
        "chat.mistral.ai",
        "meta.ai",
        "you.com",
        "duck.ai",
        "huggingface.co",
        "pi.ai"
      ])
    );
  });
});

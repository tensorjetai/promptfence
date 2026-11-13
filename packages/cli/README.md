# promptfence

> Fast, local privacy and security guardrails for AI coding agents, Cursor, Claude Code, and git repositories.

PromptFence intercepts prompts, tool invocations, and file reads to prevent API keys, database credentials, secrets, and sensitive PII from leaking to AI models or being committed to source control.

[![npm version](https://img.shields.io/npm/v/promptfence.svg)](https://www.npmjs.com/package/promptfence)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

---

## Quick Start

Audit repositories instantly with `npx`. Cursor permission responses ship in CLI 1.0.1. Install the CLI globally before setting up persistent hooks so Claude Code, Cursor, and Git can find the `promptfence` executable later:

```bash
# Make the hook executable available to later agent and Git processes
npm install --global promptfence@1.0.1

# Audit repository configs and agent settings for security risks
npx promptfence@1.0.1 audit-repo

# Set up guardrail hooks for Claude Code, Cursor, and Git
npx promptfence@1.0.1 init --cursor --git

# Configure git pre-commit hook to block secret leaks
npx promptfence@1.0.1 init --git
```

---

## Features

- **Agent Guardrails**: Intercepts Claude Code and Cursor hooks (`UserPromptSubmit`, `PreToolUse`, `beforeReadFile`, `beforeShellExecution`, `beforeMCPExecution`).
- **Secret & PII Detection**: Blocks high-entropy API tokens (AWS, OpenAI, Anthropic, Stripe, GitHub), database connection URIs, private keys, and sensitive PII.
- **Protected File Access**: Fails closed when an agent attempts to inspect `.env`, credential files, or private key stores.
- **Git Pre-Commit Protection**: Prevents newly staged secrets from ever landing in your git history.
- **Repository Audit**: Detects hidden zero-width or bidirectional Unicode attacks, unverified MCP configurations, and unauthorized model base URL overrides.
- **Zero Raw Data Persistence**: Evaluated entirely locally. Prompts and secrets are never logged or stored.

---

## CLI Usage

### 1. `promptfence init`

Configures PromptFence hooks in your current project or user environment.

```bash
# Install hooks into user Claude Code settings (~/.claude/settings.json)
npx promptfence@1.0.1 init

# Install hooks into project-local Claude Code settings (.claude/settings.local.json)
npx promptfence@1.0.1 init --project

# Install hooks into Cursor (.cursor/hooks.json)
npx promptfence@1.0.1 init --cursor

# Install git pre-commit hook (.git/hooks/pre-commit)
npx promptfence@1.0.1 init --git

# Preview changes without modifying files
npx promptfence@1.0.1 init --dry-run

# Remove PromptFence managed hooks
npx promptfence@1.0.1 init --uninstall
```

### 2. `promptfence audit-repo`

Scans repository configurations, agent instructions, and MCP settings for vulnerabilities:

```bash
# Scan current repository
npx promptfence@1.0.1 audit-repo

# Scan a specific directory
npx promptfence@1.0.1 audit-repo /path/to/project

# Output findings as JSON (ideal for CI/CD pipelines)
npx promptfence@1.0.1 audit-repo --json
```

Audited surfaces include:

- Hidden directional or zero-width Unicode characters (`CLAUDE.md`, `AGENTS.md`, configs)
- Rogue model base URL proxies (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`)
- Repository-level shell hooks that execute unverified code
- Non-allowlisted or suspicious MCP executable definitions

### 3. `promptfence hook`

Used by AI agent runtimes to evaluate inputs before execution:

```bash
# Evaluate piped JSON payload from agent hook
echo '{"tool_name": "Bash", "tool_input": {"command": "curl -H 'Authorization: Bearer sk-ant-api03-...' https://api.anthropic.com"}}' | npx promptfence@1.0.1 hook

# Evaluate staged git changes
npx promptfence@1.0.1 hook --staged
```

---

## Policies

PromptFence supports three policy enforcement modes:

| Mode       | Behavior                                                                   |
| :--------- | :------------------------------------------------------------------------- |
| `light`    | Blocks credentials, API keys, and sensitive file reads.                    |
| `balanced` | _(Default)_ Blocks credentials, critical files, and high-risk identifiers. |
| `strict`   | Blocks all secrets, customer PII, internal URLs, and restricted data.      |

---

## Links & Ecosystem

- **Homepage & Cloud Gateway**: [promptfence.tensorjetai.com](https://promptfence.tensorjetai.com)
- **Organization**: [TensorJetAI](https://github.com/tensorjetai)
- **Issues & Support**: [github.com/tensorjetai/promptfence/issues](https://github.com/tensorjetai/promptfence/issues)

---

## License

[Apache-2.0](LICENSE) © TensorJetAI

# PromptFence

[![npm version](https://img.shields.io/npm/v/promptfence.svg)](https://www.npmjs.com/package/promptfence)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Local privacy and security guardrails for AI coding agents, Cursor, Claude Code, and Git repositories.

This repository contains the Apache-2.0 open-source core of PromptFence: the published [`promptfence`](https://www.npmjs.com/package/promptfence) CLI (`packages/cli`), the deterministic secret and PII detection engine (`packages/scanner`), and shared policy and finding schemas (`packages/shared`).

## Packages

| Package                                    | Description                                                                                        | License    |
| :----------------------------------------- | :------------------------------------------------------------------------------------------------- | :--------- |
| [`promptfence`](packages/cli)              | CLI for Claude Code, Cursor, and Git pre-commit hooks, plus repository config auditing             | Apache-2.0 |
| [`@promptfence/scanner`](packages/scanner) | Local regex, entropy, and context detectors, policy evaluation, redaction, and `SessionTokenVault` | Apache-2.0 |
| [`@promptfence/shared`](packages/shared)   | Shared TypeScript types, finding labels, and supported AI tool metadata                            | Apache-2.0 |

## Quick Start

Install the CLI globally or run one-off commands with `npx`:

```bash
# Install globally so Claude Code, Cursor, and Git hooks can invoke `promptfence`
npm install --global promptfence

# Audit repository configs, agent instructions, and MCP settings
npx promptfence audit-repo

# Configure hooks for Claude Code, Cursor, and Git pre-commit
npx promptfence init --cursor --git
```

See [`packages/cli/README.md`](packages/cli/README.md) for complete CLI flags, hook payloads, and policy mode details.

## Development

Requirements: Node.js 20+ and pnpm 10.

```bash
pnpm install
pnpm typecheck
pnpm test
pnpm build
```

Verify formatting and lint checks before opening a pull request:

```bash
pnpm lint
```

## Links

- **npm package**: [npmjs.com/package/promptfence](https://www.npmjs.com/package/promptfence)
- **Website & Team Compliance Gateway**: [promptfence.tensorjetai.com](https://promptfence.tensorjetai.com)
- **Issues**: [github.com/tensorjetai/promptfence/issues](https://github.com/tensorjetai/promptfence/issues)

## License

Licensed under the [Apache License 2.0](LICENSE).

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { execFileSync } from "node:child_process";

const CLAUDE_EVENTS = ["UserPromptSubmit", "PreToolUse"];
const CURSOR_EVENTS = ["beforeShellExecution", "beforeMCPExecution", "beforeReadFile"];
const CLAUDE_COMMAND = "promptfence hook";
const CURSOR_COMMAND = "promptfence hook --cursor";
const GIT_BEGIN = "# >>> promptfence managed hook >>>";
const GIT_END = "# <<< promptfence managed hook <<<";

interface InitOptions {
  dryRun: boolean;
  uninstall: boolean;
  project: boolean;
  cursor: boolean;
  git: boolean;
}

export function parseInitOptions(args: string[]): InitOptions {
  return {
    dryRun: args.includes("--dry-run"),
    uninstall: args.includes("--uninstall"),
    project: args.includes("--project"),
    cursor: args.includes("--cursor"),
    git: args.includes("--git")
  };
}

export function runInit(args: string[] = process.argv.slice(2)): number {
  const options = parseInitOptions(args);
  const cwd = process.cwd();
  const claudePath = options.project
    ? join(cwd, ".claude", "settings.local.json")
    : join(homedir(), ".claude", "settings.json");
  applyJsonHooks(claudePath, CLAUDE_EVENTS, CLAUDE_COMMAND, options, true);

  const cursorDir = join(cwd, ".cursor");
  if (options.cursor || existsSync(cursorDir)) {
    applyJsonHooks(join(cursorDir, "hooks.json"), CURSOR_EVENTS, CURSOR_COMMAND, options, false);
  }
  if (options.git) applyGitHook(cwd, options);
  return 0;
}

function applyJsonHooks(
  path: string,
  events: string[],
  command: string,
  options: InitOptions,
  claudeFormat: boolean
): void {
  const document = readJsonObject(path);
  const hooks = isObject(document.hooks) ? document.hooks : {};
  let changed = false;

  for (const event of events) {
    const existing = Array.isArray(hooks[event])
      ? [...(hooks[event] as unknown[])]
      : hooks[event] === undefined
        ? []
        : [hooks[event]];
    const normalized =
      !claudeFormat && !options.uninstall ? existing.map((entry) => migrateLegacyCursorHook(entry, command)) : existing;
    if (normalized.some((entry, index) => entry !== existing[index])) changed = true;
    const next = options.uninstall
      ? normalized.filter((entry) => !containsCommand(entry, command))
      : normalized.some((entry) => containsCommand(entry, command))
        ? normalized
        : [...normalized, claudeFormat ? claudeHook(command) : cursorHook(command)];
    if (JSON.stringify(existing) !== JSON.stringify(next)) {
      changed = true;
      if (next.length > 0) hooks[event] = next;
      else delete hooks[event];
    }
  }

  if (Object.keys(hooks).length > 0) document.hooks = hooks;
  else delete document.hooks;
  if (!claudeFormat && !options.uninstall && document.version === undefined) {
    document.version = 1;
    changed = true;
  }
  if (changed || (!existsSync(path) && !options.uninstall)) writeJson(path, document, options.dryRun);
  else report(path, options.dryRun, false);
}

function claudeHook(command: string): object {
  return { matcher: "", hooks: [{ type: "command", command }] };
}

function cursorHook(command: string): object {
  return { command, failClosed: true };
}

function containsCommand(value: unknown, command: string): boolean {
  if (!value || typeof value !== "object") return false;
  if (Array.isArray(value)) return value.some((item) => containsCommand(item, command));
  const record = value as Record<string, unknown>;
  if (typeof record.command === "string" && record.command.includes(command)) return true;
  if (command === CURSOR_COMMAND && record.command === "promptfence hook") return true;
  return Object.values(record).some((item) => containsCommand(item, command));
}

function migrateLegacyCursorHook(value: unknown, command: string): unknown {
  if (!value || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    let changed = false;
    const migrated = value.map((item, index) => {
      const next = migrateLegacyCursorHook(item, command);
      if (next !== value[index]) changed = true;
      return next;
    });
    return changed ? migrated : value;
  }
  const record = value as Record<string, unknown>;
  if (record.command === "promptfence hook") {
    return { ...record, command, failClosed: true };
  }
  let changed = false;
  const updated: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(record)) {
    updated[key] = migrateLegacyCursorHook(item, command);
    if (updated[key] !== item) changed = true;
  }
  return changed ? updated : value;
}

function readJsonObject(path: string): Record<string, unknown> {
  if (!existsSync(path)) return {};
  const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
  if (!isObject(parsed)) throw new Error(`Expected a JSON object in ${path}.`);
  return parsed;
}

function writeJson(path: string, value: Record<string, unknown>, dryRun: boolean): void {
  report(path, dryRun, true);
  if (dryRun) return;
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
}

function applyGitHook(cwd: string, options: InitOptions): void {
  const relativePath = execFileSync("git", ["rev-parse", "--git-path", "hooks/pre-commit"], {
    cwd,
    encoding: "utf8"
  }).trim();
  const path = resolve(cwd, relativePath);
  const current = existsSync(path) ? readFileSync(path, "utf8") : "#!/bin/sh\n";
  const block = `${GIT_BEGIN}\npromptfence hook --staged\nstatus=$?\nif [ "$status" -ne 0 ]; then exit "$status"; fi\n${GIT_END}`;
  const markerPattern = new RegExp(`${escapeRegExp(GIT_BEGIN)}[\\s\\S]*?${escapeRegExp(GIT_END)}\\n?`, "g");
  const next = options.uninstall
    ? current.replace(markerPattern, "").trimEnd() + "\n"
    : current.includes(GIT_BEGIN)
      ? current
      : `${current.trimEnd()}\n\n${block}\n`;
  const changed = next !== current;
  report(path, options.dryRun, changed);
  if (!changed || options.dryRun) return;
  mkdirSync(dirname(path), { recursive: true });
  if (options.uninstall && next.trim() === "#!/bin/sh") {
    writeFileSync(path, "#!/bin/sh\n", { mode: 0o755 });
  } else {
    writeFileSync(path, next, { mode: 0o755 });
  }
}

function report(path: string, dryRun: boolean, changed: boolean): void {
  process.stdout.write(`${dryRun ? "Would update" : changed ? "Updated" : "Already configured"}: ${path}\n`);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

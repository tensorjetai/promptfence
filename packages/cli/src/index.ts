import { runAuditRepo } from "./audit-repo";
import { runHook } from "./hook";
import { runInit } from "./init";
import { runSync } from "./team-sync";

const [command, ...args] = process.argv.slice(2);

if (command === "hook") {
  process.exitCode = await runHook(args);
} else if (command === "init") {
  try {
    process.exitCode = runInit(args);
  } catch {
    process.stderr.write(
      "PromptFence could not update the requested hook configuration. No existing hook was overwritten.\n"
    );
    process.exitCode = 1;
  }
} else if (command === "audit-repo") {
  try {
    process.exitCode = runAuditRepo(args);
  } catch {
    process.stderr.write("PromptFence could not complete the repository audit.\n");
    process.exitCode = 1;
  }
} else if (command === "sync") {
  try {
    process.exitCode = await runSync(args);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : "PromptFence sync failed."}\n`);
    process.exitCode = 1;
  }
} else {
  process.stdout.write(`${helpText()}\n`);
  process.exitCode = command === "--help" || command === "-h" || command === undefined ? 0 : 1;
}

function helpText(): string {
  return [
    "PromptFence CLI",
    "",
    "Usage:",
    "  promptfence init [--project] [--cursor] [--git] [--dry-run] [--uninstall]",
    "  promptfence sync --token <install-token> [--url <dashboard-url>]",
    "  promptfence hook [--staged]",
    "  promptfence audit-repo [directory] [--json]"
  ].join("\n");
}

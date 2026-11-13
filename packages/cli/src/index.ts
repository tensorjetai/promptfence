import { runAuditRepo } from "./audit-repo";
import { runHook } from "./hook";
import { runInit } from "./init";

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
    "  promptfence hook [--staged]",
    "  promptfence audit-repo [directory] [--json]"
  ].join("\n");
}

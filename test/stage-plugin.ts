import { cp, mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const EXCLUDED = new Set(["node_modules", ".git", "test"]);

/**
 * Stages a clean copy of the plugin (without `node_modules`, `.git`, or `test`)
 * into a temporary directory so `testServer` builds it identically to a deployed Pi Roam install.
 */
export async function stagePlugin(): Promise<{
  readonly dir: string;
  readonly cleanup: () => Promise<void>;
}> {
  const dir = await mkdtemp(join(tmpdir(), "pi-roam-accounts-"));
  const entries = await readdir(PLUGIN_ROOT);
  for (const name of entries) {
    if (EXCLUDED.has(name)) {
      continue;
    }
    await cp(join(PLUGIN_ROOT, name), join(dir, name), { recursive: true });
  }
  return {
    dir,
    cleanup: () => rm(dir, { recursive: true, force: true }),
  };
}

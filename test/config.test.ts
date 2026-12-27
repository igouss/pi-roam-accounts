import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { readEnvSecret } from "../config-store.ts";

const SECRET_ENV_KEYS = [
  "PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN",
  "PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN_FILE",
  "PI_ROAM_ACCOUNTS_ACCESS_SECRET",
  "PI_ROAM_ACCOUNTS_ACCESS_SECRET_FILE",
  "PI_ROAM_ACCOUNTS_PROXY_SECRET",
  "PI_ROAM_ACCOUNTS_PROXY_SECRET_FILE",
] as const;

type SecretEnvKey = (typeof SECRET_ENV_KEYS)[number];

function withEnv<T>(overrides: Partial<Record<SecretEnvKey, string | undefined>>, fn: () => T): T {
  const saved = new Map<SecretEnvKey, string | undefined>();
  for (const key of SECRET_ENV_KEYS) {
    saved.set(key, process.env[key]);
    const next = overrides[key];
    if (next === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = next;
    }
  }
  try {
    return fn();
  } finally {
    for (const [key, prev] of saved) {
      if (prev === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = prev;
      }
    }
  }
}

describe("config-store.ts *_FILE secret resolution", () => {
  it("reads directoryToken, accessSecret, and proxySecret from *_FILE env vars with fallback", () => {
    const dir = mkdtempSync(join(tmpdir(), "pi-roam-accounts-secrets-"));
    try {
      const cases = [
        {
          slot: "directoryToken" as const,
          fileVar: "PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN_FILE" as const,
          inlineVar: "PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN" as const,
          filename: "directory-token",
        },
        {
          slot: "accessSecret" as const,
          fileVar: "PI_ROAM_ACCOUNTS_ACCESS_SECRET_FILE" as const,
          inlineVar: "PI_ROAM_ACCOUNTS_ACCESS_SECRET" as const,
          filename: "access-secret",
        },
        {
          slot: "proxySecret" as const,
          fileVar: "PI_ROAM_ACCOUNTS_PROXY_SECRET_FILE" as const,
          inlineVar: "PI_ROAM_ACCOUNTS_PROXY_SECRET" as const,
          filename: "proxy-secret",
        },
      ];

      for (const { slot, fileVar, inlineVar, filename } of cases) {
        const path = join(dir, filename);
        writeFileSync(path, `  file-${filename}\n`, { mode: 0o600 });

        withEnv({ [fileVar]: path, [inlineVar]: `inline-${filename}` }, () => {
          assert.equal(readEnvSecret(slot), `file-${filename}`);
        });

        withEnv(
          { [fileVar]: join(dir, `missing-${filename}`), [inlineVar]: `inline-${filename}` },
          () => {
            assert.equal(readEnvSecret(slot), `inline-${filename}`);
          },
        );

        withEnv({ [fileVar]: join(dir, `missing-${filename}`) }, () => {
          assert.equal(readEnvSecret(slot), undefined);
        });

        const emptyPath = join(dir, `empty-${filename}`);
        writeFileSync(emptyPath, "  \n", { mode: 0o600 });
        withEnv({ [fileVar]: emptyPath }, () => {
          assert.equal(readEnvSecret(slot), undefined);
        });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

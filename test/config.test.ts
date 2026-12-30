import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { withEnvSync } from "@igouss/pi-roam-kit/testing";
import { readEnvSecret } from "../config-store.ts";

const CLEARED_SECRET_ENV = {
  PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN: undefined,
  PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN_FILE: undefined,
  PI_ROAM_ACCOUNTS_ACCESS_SECRET: undefined,
  PI_ROAM_ACCOUNTS_ACCESS_SECRET_FILE: undefined,
  PI_ROAM_ACCOUNTS_PROXY_SECRET: undefined,
  PI_ROAM_ACCOUNTS_PROXY_SECRET_FILE: undefined,
} as const;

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

        withEnvSync(
          { ...CLEARED_SECRET_ENV, [fileVar]: path, [inlineVar]: `inline-${filename}` },
          () => {
            assert.equal(readEnvSecret(slot), `file-${filename}`);
          },
        );

        withEnvSync(
          {
            ...CLEARED_SECRET_ENV,
            [fileVar]: join(dir, `missing-${filename}`),
            [inlineVar]: `inline-${filename}`,
          },
          () => {
            assert.equal(readEnvSecret(slot), `inline-${filename}`);
          },
        );

        withEnvSync({ ...CLEARED_SECRET_ENV, [fileVar]: join(dir, `missing-${filename}`) }, () => {
          assert.equal(readEnvSecret(slot), undefined);
        });

        const emptyPath = join(dir, `empty-${filename}`);
        writeFileSync(emptyPath, "  \n", { mode: 0o600 });
        withEnvSync({ ...CLEARED_SECRET_ENV, [fileVar]: emptyPath }, () => {
          assert.equal(readEnvSecret(slot), undefined);
        });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

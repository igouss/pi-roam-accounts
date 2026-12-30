import assert from "node:assert/strict";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as ctx, until } from "@earendil-works/pi-roam/v1";
import { FileVaultKind } from "@earendil-works/pi-roam/v1/secrets";
import { OneThing } from "@earendil-works/pi-roam/v1/server";
import { RestoreCarryOvers } from "@earendil-works/pi-roam/v1/server/backup";
import { owner as machineOwner, testServer } from "@earendil-works/pi-roam/v1/testing";
import { stagePlugin } from "@igouss/pi-roam-kit/testing";
import { AccountsConfig } from "../contract.server.ts";
import { AccountConnection } from "../contract.ts";
import { accountsPlugin } from "../plugin.ts";

const PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("igouss.accounts RestoreCarryOvers", () => {
  it("exports configured external accounts settings and vault secrets and re-applies them cleanly", async () => {
    const staged = await stagePlugin({ root: PLUGIN_ROOT, prefix: "pi-roam-accounts-" });
    const server = await testServer({ plugins: [staged.dir] }, ctx);
    try {
      await machineOwner(server, ctx);
      const one = await server.host.get(OneThing, { kind: AccountConnection.name }, ctx);
      const connectionId = await until(one.thing, (id) => id.length > 0, ctx);
      const vaultOne = await server.host.get(OneThing, { kind: FileVaultKind.name }, ctx);
      await until(vaultOne.thing, (id) => id.length > 0, ctx);

      await server.host.root(async (rootCtx) => {
        const config = await rootCtx.get(AccountsConfig, {});
        await config.configure(
          {
            thing: connectionId,
            settings: {
              enabled: true,
              publicUrl: "https://pi.example.ts.net",
              ownerIdentity: "owner@example.com",
              autoProvision: "person",
              directoryUrl: "https://idp.example.ts.net/directory",
              directoryScope: "team-a",
              accessMirrorUrl: "https://idp.example.ts.net/mirror",
              syncIntervalSeconds: 120,
              directoryToken: { kind: "set", value: "dir-secret-1" },
              accessSecret: { kind: "set", value: "acc-secret-2" },
              proxySecret: { kind: "set", value: "prx-secret-3" },
            },
          },
          rootCtx,
        );

        const carryOvers = (await server.host.registry(RestoreCarryOvers, rootCtx)).value;
        const entry = carryOvers.get(accountsPlugin.id("connection"));
        assert.ok(entry !== undefined, "expected igouss.accounts.connection in RestoreCarryOvers");
        assert.equal(entry.value.stage, "sign-ins");
        const exported = await entry.value.exported(rootCtx);
        assert.ok(exported !== null, "expected non-null exported carry-over record");

        await config.configure(
          {
            thing: connectionId,
            settings: {
              enabled: false,
              publicUrl: "",
              ownerIdentity: "",
              autoProvision: "none",
              directoryUrl: "",
              directoryScope: "default",
              accessMirrorUrl: "",
              syncIntervalSeconds: 300,
              directoryToken: { kind: "clear" },
              accessSecret: { kind: "clear" },
              proxySecret: { kind: "clear" },
            },
          },
          rootCtx,
        );
        assert.equal(await config.secret({ slot: "directoryToken" }, rootCtx), "");

        await entry.value.apply(exported, rootCtx);
        assert.equal(config.settings.value.enabled, true);
        assert.equal(config.settings.value.publicUrl, "https://pi.example.ts.net");
        assert.equal(config.settings.value.ownerIdentity, "owner@example.com");
        assert.equal(config.settings.value.directoryScope, "team-a");
        assert.equal(await config.secret({ slot: "directoryToken" }, rootCtx), "dir-secret-1");
        assert.equal(await config.secret({ slot: "accessSecret" }, rootCtx), "acc-secret-2");
        assert.equal(await config.secret({ slot: "proxySecret" }, rootCtx), "prx-secret-3");
      }, ctx);

      assert.equal(server.errors.length, 0, `unexpected errors: ${JSON.stringify(server.errors)}`);
    } finally {
      await server.close(ctx);
      await staged.cleanup();
    }
  });
});

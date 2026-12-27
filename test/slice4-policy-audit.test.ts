import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { BACKGROUND_CONTEXT as ctx, until, withTicks } from "@earendil-works/pi-roam/v1";
import { OneThing } from "@earendil-works/pi-roam/v1/server";
import { SignInFlow, SignIns } from "@earendil-works/pi-roam/v1/server/sign-in";
import {
  ids,
  owner as machineOwner,
  person as makePerson,
  testServer,
  thingsStore,
} from "@earendil-works/pi-roam/v1/testing";
import { AccountsConfig } from "../contract.server.ts";
import { AccountConnection } from "../contract.ts";
import { ACCOUNTS_PROVIDER } from "../plugin.ts";
import { stagePlugin } from "./stage-plugin.ts";

const TEST_BY = { kind: "plugin" as const, plugin: ids.plugin("test.policy") };

const ENV_KEYS = [
  "PI_ROAM_PUBLIC_URL",
  "PI_ROAM_ACCOUNTS_OWNER",
  "PI_ROAM_ACCOUNTS_AUTO_PROVISION",
  "PI_ROAM_ACCOUNTS_DIRECTORY_URL",
  "PI_ROAM_ACCOUNTS_DIRECTORY_SCOPE",
  "PI_ROAM_ACCOUNTS_ENABLED",
] as const;

type EnvKey = (typeof ENV_KEYS)[number];

async function withEnv<T>(env: Partial<Record<EnvKey, string>>, fn: () => Promise<T>): Promise<T> {
  const saved = new Map<EnvKey, string | undefined>();
  for (const key of ENV_KEYS) {
    saved.set(key, process.env[key]);
    process.env[key] = env[key] ?? "";
  }
  try {
    return await fn();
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

describe("Slice 4 — Declarative Policy Reconciliation and Admin Identity Controls", () => {
  it("loads declarative env configuration with zero manual UI clicks and supports policy updates + identity audit/revocation", async () => {
    await withEnv(
      {
        PI_ROAM_PUBLIC_URL: "https://devbox.mist-walleye.ts.net",
        PI_ROAM_ACCOUNTS_OWNER: "owner@example.com",
        PI_ROAM_ACCOUNTS_AUTO_PROVISION: "person",
        PI_ROAM_ACCOUNTS_DIRECTORY_SCOPE: "devbox",
        PI_ROAM_ACCOUNTS_ENABLED: "true",
      },
      async () => {
        const staged = await stagePlugin();
        const server = await testServer({ plugins: [staged.dir] }, ctx);
        try {
          const owner = await machineOwner(server, ctx);
          const store = await thingsStore(server.host, ctx);
          const accountOne = await server.host.get(OneThing, { kind: AccountConnection.name }, ctx);
          const connectionId = await until(accountOne.thing, (id) => id.length > 0, ctx);

          const alice = await makePerson(server, { name: "Alice Audit" }, ctx);
          const flow = await server.host.get(SignInFlow, {}, ctx);
          await flow.identify(
            { provider: ACCOUNTS_PROVIDER, subject: "alice@example.com", person: alice.person },
            ctx,
          );
          await store.setRole(
            {
              workspace: store.pi,
              party: { kind: "person", person: alice.person },
              role: "viewer",
              source: TEST_BY,
              by: TEST_BY,
            },
            ctx,
          );
          const signIns = await server.host.get(SignIns, {}, ctx);
          const issued = await signIns.issue(
            {
              person: alice.person,
              name: "Alice Audit",
              provider: ACCOUNTS_PROVIDER,
              subject: "alice@example.com",
              label: "Tailscale · Alice",
              kind: "browser",
            },
            ctx,
          );

          await server.host.root(
            async (ownerCtx) => {
              const ref = withTicks(
                await ownerCtx.get(AccountConnection.contract, {
                  workspace: store.pi,
                  thing: connectionId,
                }),
                "manage",
              );
              assert.ok(ref !== undefined, "expected manage tick for owner");

              assert.equal(ref.settings.value.enabled, true);
              assert.equal(ref.settings.value.publicUrl, "https://devbox.mist-walleye.ts.net");
              assert.equal(ref.settings.value.ownerIdentity, "owner@example.com");
              assert.equal(ref.settings.value.directoryScope, "devbox");

              const listed = await ref.listIdentities({}, ownerCtx);
              const aliceRow = listed.find((row) => row.subject === "alice@example.com");
              assert.ok(
                aliceRow !== undefined,
                "expected alice@example.com in identity audit list",
              );
              assert.equal(aliceRow.personName, "Alice Audit");
              assert.equal(aliceRow.activeSignIns, 1);
              assert.equal(aliceRow.hasRole, true);

              const revoked = await ref.revokeSubject({ subject: "alice@example.com" }, ownerCtx);
              assert.deepEqual(revoked, {
                revoked: true,
                provider: ACCOUNTS_PROVIDER,
                subject: "alice@example.com",
              });
            },
            ctx,
            { principal: owner },
          );

          assert.equal(await signIns.verify(issued.token, ctx), null);

          const config = await server.host.get(AccountsConfig, {}, ctx);
          await config.applyPolicy(
            {
              enabled: true,
              publicUrl: "https://updated.mist-walleye.ts.net",
              ownerIdentity: "owner@example.com",
              autoProvision: "none",
              directoryUrl: "",
              directoryScope: "corp",
              accessMirrorUrl: "",
              syncIntervalSeconds: "120",
            },
            ctx,
          );
          await until(
            config.settings,
            (s) =>
              s.publicUrl === "https://updated.mist-walleye.ts.net" &&
              s.autoProvision === "none" &&
              s.syncIntervalSeconds === 120,
            ctx,
          );
        } finally {
          await server.close(ctx);
          await staged.cleanup();
        }
      },
    );
  });
});

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { BACKGROUND_CONTEXT as ctx, until, Workspace, withTicks } from "@earendil-works/pi-roam/v1";
import { FileVaultKind } from "@earendil-works/pi-roam/v1/secrets";
import { OneThing } from "@earendil-works/pi-roam/v1/server";
import { SignIns } from "@earendil-works/pi-roam/v1/server/sign-in";
import {
  owner as machineOwner,
  person as makePerson,
  refused,
  testServer,
  thingsStore,
} from "@earendil-works/pi-roam/v1/testing";
import { stagePlugin } from "@igouss/pi-roam-kit/testing";
import { PROXY_SECRET_HEADER, RELAY_ADMISSION_HEADER, RELAY_PRINCIPAL_HEADER } from "../auth.ts";
import { AccountsConfig, AccountsRuntime } from "../contract.server.ts";
import { AccountConnection } from "../contract.ts";
import { ACCOUNTS_ADMISSION_PROVIDER } from "../plugin.ts";
import {
  ACCESS_SECRET,
  PLUGIN_ROOT,
  PROXY_SECRET,
  PUBLIC_HOST,
  PUBLIC_URL,
  startMockGateway,
  TEST_BY,
  waitUntilCondition,
  withEnv,
} from "./slice3-helpers.ts";

describe("Slice 3 — Invites and Vault Config", () => {
  it("never redeems invite links on GET, redeems on POST with guest admission mirroring, and revokes admissions", async () => {
    const gateway = await startMockGateway(ACCESS_SECRET);
    try {
      await withEnv(
        {
          PI_ROAM_PUBLIC_URL: PUBLIC_URL,
          PI_ROAM_ACCOUNTS_OWNER: "owner@example.com",
          PI_ROAM_ACCOUNTS_ACCESS_MIRROR_URL: gateway.url,
          PI_ROAM_ACCOUNTS_ACCESS_SECRET: ACCESS_SECRET,
          PI_ROAM_ACCOUNTS_PROXY_SECRET: PROXY_SECRET,
          PI_ROAM_ACCOUNTS_ENABLED: "true",
        },
        async () => {
          const staged = await stagePlugin({ root: PLUGIN_ROOT, prefix: "pi-roam-accounts-" });
          const server = await testServer({ plugins: [staged.dir] }, ctx);
          try {
            const owner = await machineOwner(server, ctx);
            const store = await thingsStore(server.host, ctx);
            const created = await server.host.root(
              async (ownerCtx) => {
                const ws = await ownerCtx.get(Workspace, { workspace: store.pi });
                assert.ok(ws.invite !== undefined, "expected invite capability on Pi workspace");
                return ws.invite({ role: "viewer", uses: 1, expires: 60 * 60_000 }, ownerCtx);
              },
              ctx,
              { principal: owner },
            );
            assert.ok(
              created.url.startsWith(`${PUBLIC_URL}/_pi-roam/invite/`),
              `expected invite URL to use public origin, got: ${created.url}`,
            );
            const inviteToken = created.url.slice(`${PUBLIC_URL}/_pi-roam/invite/`.length);

            const getInvite = await fetch(
              `http://127.0.0.1:${server.port}/_pi-roam/invite/${inviteToken}`,
              {
                method: "GET",
                headers: {
                  "x-forwarded-host": PUBLIC_HOST,
                  [PROXY_SECRET_HEADER]: PROXY_SECRET,
                  [RELAY_PRINCIPAL_HEADER]: "joining",
                  [RELAY_ADMISSION_HEADER]: "guest-adm-42",
                },
              },
            );
            assert.equal(getInvite.status, 200);
            assert.ok((getInvite.headers.get("content-type") ?? "").includes("text/html"));
            assert.equal(
              gateway.latest()?.admissions.includes("guest-adm-42") ?? false,
              false,
              "GET on invite link must not admit or mirror a guest",
            );

            const postInvite = await fetch(`http://127.0.0.1:${server.port}/_pi-roam/invite/`, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                "x-forwarded-host": PUBLIC_HOST,
                [PROXY_SECRET_HEADER]: PROXY_SECRET,
                [RELAY_PRINCIPAL_HEADER]: "joining",
                [RELAY_ADMISSION_HEADER]: "guest-adm-42",
              },
              body: JSON.stringify({ token: inviteToken, name: "Guest Ada" }),
            });
            assert.equal(postInvite.status, 200);
            const redeemedBody = (await postInvite.json()) as { readonly token?: string };
            assert.ok(typeof redeemedBody.token === "string" && redeemedBody.token.length > 0);

            await waitUntilCondition(
              () => gateway.latest()?.admissions.includes("guest-adm-42") === true,
              "guest-adm-42 mirrored to gateway",
            );

            const admAllowed = await fetch(
              `http://127.0.0.1:${server.port}/_pi-roam/accounts/forward-auth?admission=guest-adm-42`,
              {
                headers: { authorization: `Bearer ${ACCESS_SECRET}` },
              },
            );
            assert.equal(admAllowed.status, 200);
            assert.equal(admAllowed.headers.get("x-pi-accounts-role"), "admission");

            const runtime = await server.host.get(AccountsRuntime, {}, ctx);
            await runtime.revokeSubject(
              { provider: ACCOUNTS_ADMISSION_PROVIDER, subject: "guest-adm-42" },
              ctx,
            );

            const signIns = await server.host.get(SignIns, {}, ctx);
            assert.equal(await signIns.verify(redeemedBody.token, ctx), null);

            await waitUntilCondition(() => {
              const snap = gateway.latest();
              return snap !== undefined && !snap.admissions.includes("guest-adm-42");
            }, "guest-adm-42 removed from mirrored admissions");

            const admDenied = await fetch(
              `http://127.0.0.1:${server.port}/_pi-roam/accounts/forward-auth?admission=guest-adm-42`,
              {
                headers: { authorization: `Bearer ${ACCESS_SECRET}` },
              },
            );
            assert.equal(admDenied.status, 403);
          } finally {
            await server.close(ctx);
            await staged.cleanup();
          }
        },
      );
    } finally {
      await gateway.close();
    }
  });

  it("stores credentials strictly in Pi Secrets vault and enforces owner-only configure on AccountConnection", async () => {
    await withEnv(
      {
        PI_ROAM_PUBLIC_URL: PUBLIC_URL,
        PI_ROAM_ACCOUNTS_OWNER: "owner@example.com",
        PI_ROAM_ACCOUNTS_ENABLED: "true",
      },
      async () => {
        const staged = await stagePlugin({ root: PLUGIN_ROOT, prefix: "pi-roam-accounts-" });
        const server = await testServer({ plugins: [staged.dir] }, ctx);
        try {
          const owner = await machineOwner(server, ctx);
          const adminPerson = await makePerson(server, { name: "Non-Owner Admin" }, ctx);
          const store = await thingsStore(server.host, ctx);
          await store.setRole(
            {
              workspace: store.pi,
              party: { kind: "person", person: adminPerson.person },
              role: "admin",
              source: TEST_BY,
              by: TEST_BY,
            },
            ctx,
          );

          const accountOne = await server.host.get(OneThing, { kind: AccountConnection.name }, ctx);
          const seededThingId = await until(accountOne.thing, (id) => id.length > 0, ctx);
          const vaultOne = await server.host.get(OneThing, { kind: FileVaultKind.name }, ctx);
          await until(vaultOne.thing, (id) => id.length > 0, ctx);

          await server.host.root(
            async (ownerCtx) => {
              const thingRef = withTicks(
                await ownerCtx.get(AccountConnection.contract, {
                  workspace: store.pi,
                  thing: seededThingId,
                }),
                "manage",
              );
              assert.ok(thingRef !== undefined, "expected manage tick for owner");
              await thingRef.configure(
                {
                  settings: {
                    enabled: true,
                    publicUrl: PUBLIC_URL,
                    ownerIdentity: "owner@example.com",
                    autoProvision: "none",
                    directoryUrl: "https://dir.internal.ts.net",
                    directoryScope: "corp",
                    accessMirrorUrl: "https://gw.internal.ts.net/v1/access",
                    syncIntervalSeconds: 120,
                    directoryToken: { kind: "set", value: "super-secret-dir-token" },
                    accessSecret: { kind: "set", value: "super-secret-access-key" },
                    proxySecret: { kind: "set", value: "super-secret-proxy-key" },
                  },
                },
                ownerCtx,
              );
              await until(
                thingRef.settings,
                (s) =>
                  s.hasDirectoryToken &&
                  s.hasAccessSecret &&
                  s.hasProxySecret &&
                  s.directoryScope === "corp",
                ownerCtx,
              );
              const serializedState = JSON.stringify(thingRef.settings.value);
              assert.equal(serializedState.includes("super-secret-dir-token"), false);
              assert.equal(serializedState.includes("super-secret-access-key"), false);
              assert.equal(serializedState.includes("super-secret-proxy-key"), false);
            },
            ctx,
            { principal: owner },
          );

          const config = await server.host.get(AccountsConfig, {}, ctx);
          assert.equal(
            await config.secret({ slot: "directoryToken" }, ctx),
            "super-secret-dir-token",
          );
          assert.equal(
            await config.secret({ slot: "accessSecret" }, ctx),
            "super-secret-access-key",
          );
          assert.equal(await config.secret({ slot: "proxySecret" }, ctx), "super-secret-proxy-key");

          await server.host.root(
            async (adminCtx) => {
              const adminThing = withTicks(
                await adminCtx.get(AccountConnection.contract, {
                  workspace: store.pi,
                  thing: seededThingId,
                }),
                "manage",
              );
              assert.ok(adminThing !== undefined, "expected manage tick for admin");
              await refused(
                adminThing.configure(
                  {
                    settings: {
                      enabled: false,
                      publicUrl: PUBLIC_URL,
                      ownerIdentity: "evil@example.com",
                      autoProvision: "person",
                      directoryUrl: "",
                      directoryScope: "corp",
                      accessMirrorUrl: "",
                      syncIntervalSeconds: 300,
                    },
                  },
                  adminCtx,
                ),
                "forbidden",
              );
            },
            ctx,
            { principal: adminPerson },
          );
        } finally {
          await server.close(ctx);
          await staged.cleanup();
        }
      },
    );
  });
});

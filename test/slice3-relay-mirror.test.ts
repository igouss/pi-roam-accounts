import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as ctx, until, Workspace, withTicks } from "@earendil-works/pi-roam/v1";
import { FileVaultKind } from "@earendil-works/pi-roam/v1/secrets";
import { OneThing } from "@earendil-works/pi-roam/v1/server";
import { SignInFlow, SignIns } from "@earendil-works/pi-roam/v1/server/sign-in";
import {
  ids,
  owner as machineOwner,
  person as makePerson,
  refused,
  testServer,
  thingsStore,
} from "@earendil-works/pi-roam/v1/testing";
import { stagePlugin, waitFor, withEnv as withKitEnv } from "@igouss/pi-roam-kit/testing";
import { PROXY_SECRET_HEADER, RELAY_ADMISSION_HEADER, RELAY_PRINCIPAL_HEADER } from "../auth.ts";
import { type AccessSnapshot, AccountsConfig, AccountsRuntime } from "../contract.server.ts";
import { AccountConnection } from "../contract.ts";
import { ACCOUNTS_ADMISSION_PROVIDER, ACCOUNTS_PROVIDER } from "../plugin.ts";

const PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC_HOST = "pi-roam.mist-walleye.ts.net";
const PUBLIC_URL = `https://${PUBLIC_HOST}`;
const PROXY_SECRET = "relay-shared-secret-99";
const ACCESS_SECRET = "gateway-mirror-secret-77";
const TEST_BY = { kind: "plugin" as const, plugin: ids.plugin("test.accounts") };

const ENV_KEYS = [
  "PI_ROAM_PUBLIC_URL",
  "PI_ROAM_ACCOUNTS_OWNER",
  "PI_ROAM_ACCOUNTS_DIRECTORY_URL",
  "PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN",
  "PI_ROAM_ACCOUNTS_ACCESS_MIRROR_URL",
  "PI_ROAM_ACCOUNTS_ACCESS_SECRET",
  "PI_ROAM_ACCOUNTS_PROXY_SECRET",
  "PI_ROAM_ACCOUNTS_AUTO_PROVISION",
  "PI_ROAM_ACCOUNTS_ENABLED",
] as const;

type EnvKey = (typeof ENV_KEYS)[number];

function withEnv<T>(env: Partial<Record<EnvKey, string>>, fn: () => Promise<T>): Promise<T> {
  const cleared: Record<string, string> = {};
  for (const key of ENV_KEYS) {
    cleared[key] = "";
  }
  return withKitEnv({ ...cleared, ...env }, fn);
}

async function startMockGateway(expectedSecret: string): Promise<{
  readonly url: string;
  readonly snapshots: AccessSnapshot[];
  readonly latest: () => AccessSnapshot | undefined;
  readonly close: () => Promise<void>;
}> {
  const snapshots: AccessSnapshot[] = [];
  const server: Server = createServer((req, res) => {
    if (req.method === "PUT" && req.url === "/v1/access") {
      if (req.headers.authorization !== `Bearer ${expectedSecret}`) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as AccessSnapshot;
        snapshots.push(parsed);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}/v1/access`,
    snapshots,
    latest: () => snapshots.at(-1),
    close: () =>
      new Promise<void>((resolveClose, reject) => {
        server.close((err) => (err ? reject(err) : resolveClose()));
      }),
  };
}

function waitUntilCondition(
  check: () => boolean,
  label: string,
  timeoutMs = 10_000,
): Promise<void> {
  return waitFor(check, { label, timeoutMs, intervalMs: 25 });
}

describe("Slice 3 — RelayedIdentities, Invites, Access Mirroring, and Vault Config", () => {
  it("mirrors RolePersons changes to the external gateway and forward-auth, and removes access when last role is revoked", async () => {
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
            const flow = await server.host.get(SignInFlow, {}, ctx);
            const store = await thingsStore(server.host, ctx);
            const alice = await makePerson(server, { name: "Alice" }, ctx);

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

            await waitUntilCondition(
              () => gateway.latest()?.users.includes("alice@example.com") === true,
              "alice@example.com mirrored to gateway",
            );

            const allowedCheck = await fetch(
              `http://127.0.0.1:${server.port}/_pi-roam/accounts/forward-auth?user=alice@example.com`,
              {
                headers: { authorization: `Bearer ${ACCESS_SECRET}` },
              },
            );
            assert.equal(allowedCheck.status, 200);
            assert.equal(allowedCheck.headers.get("x-pi-accounts-role"), "user");

            const ownerCheck = await fetch(
              `http://127.0.0.1:${server.port}/_pi-roam/accounts/forward-auth?user=owner@example.com`,
              {
                headers: { authorization: `Bearer ${ACCESS_SECRET}` },
              },
            );
            assert.equal(ownerCheck.status, 200);
            assert.equal(ownerCheck.headers.get("x-pi-accounts-role"), "owner");

            const unauthCheck = await fetch(
              `http://127.0.0.1:${server.port}/_pi-roam/accounts/forward-auth?user=alice@example.com`,
            );
            assert.equal(unauthCheck.status, 401);

            await store.unsetRole(
              {
                workspace: store.pi,
                party: { kind: "person", person: alice.person },
              },
              ctx,
            );

            await waitUntilCondition(() => {
              const snap = gateway.latest();
              return snap !== undefined && !snap.users.includes("alice@example.com");
            }, "alice@example.com removed from mirrored access set");

            const deniedCheck = await fetch(
              `http://127.0.0.1:${server.port}/_pi-roam/accounts/forward-auth?user=alice@example.com`,
              {
                headers: { authorization: `Bearer ${ACCESS_SECRET}` },
              },
            );
            assert.equal(deniedCheck.status, 403);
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

  it("enforces Rule 2 on relayed requests: rejects User A's token under User B's relayed identity and blocks forged relay headers", async () => {
    await withEnv(
      {
        PI_ROAM_PUBLIC_URL: PUBLIC_URL,
        PI_ROAM_ACCOUNTS_OWNER: "owner@example.com",
        PI_ROAM_ACCOUNTS_PROXY_SECRET: PROXY_SECRET,
        PI_ROAM_ACCOUNTS_ENABLED: "true",
      },
      async () => {
        const staged = await stagePlugin({ root: PLUGIN_ROOT, prefix: "pi-roam-accounts-" });
        const server = await testServer({ plugins: [staged.dir] }, ctx);
        try {
          const flow = await server.host.get(SignInFlow, {}, ctx);
          const store = await thingsStore(server.host, ctx);

          const alice = await makePerson(server, { name: "Alice" }, ctx);
          const bob = await makePerson(server, { name: "Bob" }, ctx);
          await flow.identify(
            { provider: ACCOUNTS_PROVIDER, subject: "alice@example.com", person: alice.person },
            ctx,
          );
          await flow.identify(
            { provider: ACCOUNTS_PROVIDER, subject: "bob@example.com", person: bob.person },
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
          await store.setRole(
            {
              workspace: store.pi,
              party: { kind: "person", person: bob.person },
              role: "viewer",
              source: TEST_BY,
              by: TEST_BY,
            },
            ctx,
          );

          const forgedRelay = await fetch(
            `http://127.0.0.1:${server.port}/_pi-roam/sign-in/accounts-relay/`,
            {
              method: "POST",
              headers: {
                "x-forwarded-host": PUBLIC_HOST,
                [PROXY_SECRET_HEADER]: "forged-secret",
                "tailscale-user-login": "alice@example.com",
              },
            },
          );
          assert.equal(forgedRelay.status, 403);

          const aliceSignIn = await fetch(
            `http://127.0.0.1:${server.port}/_pi-roam/sign-in/accounts-relay/`,
            {
              method: "POST",
              headers: {
                "x-forwarded-host": PUBLIC_HOST,
                [PROXY_SECRET_HEADER]: PROXY_SECRET,
                "tailscale-user-login": "alice@example.com",
              },
            },
          );
          assert.equal(aliceSignIn.status, 200);
          const alicePayload = (await aliceSignIn.json()) as { readonly token: string };
          assert.ok(alicePayload.token.length > 0);

          const crossUserAttempt = await fetch(
            `http://127.0.0.1:${server.port}/_pi-roam/sign-out`,
            {
              method: "POST",
              headers: {
                "x-forwarded-host": PUBLIC_HOST,
                [PROXY_SECRET_HEADER]: PROXY_SECRET,
                "tailscale-user-login": "bob@example.com",
                authorization: `Bearer ${alicePayload.token}`,
              },
            },
          );
          assert.equal(
            crossUserAttempt.status,
            401,
            "token belonging to User A must be rejected under User B's relayed identity",
          );

          const signIns = await server.host.get(SignIns, {}, ctx);
          assert.notEqual(await signIns.verify(alicePayload.token, ctx), null);

          const ownUserSignOut = await fetch(`http://127.0.0.1:${server.port}/_pi-roam/sign-out`, {
            method: "POST",
            headers: {
              "x-forwarded-host": PUBLIC_HOST,
              [PROXY_SECRET_HEADER]: PROXY_SECRET,
              "tailscale-user-login": "alice@example.com",
              authorization: `Bearer ${alicePayload.token}`,
            },
          });
          assert.equal(ownUserSignOut.status, 200);
          assert.equal(await signIns.verify(alicePayload.token, ctx), null);
        } finally {
          await server.close(ctx);
          await staged.cleanup();
        }
      },
    );
  });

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

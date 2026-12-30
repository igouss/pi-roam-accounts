import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as ctx, until } from "@earendil-works/pi-roam/v1";
import { People, PluginGroupSources } from "@earendil-works/pi-roam/v1/server";
import { SignInFlow, SignIns } from "@earendil-works/pi-roam/v1/server/sign-in";
import { testServer } from "@earendil-works/pi-roam/v1/testing";
import { stagePlugin, withEnv as withKitEnv } from "@igouss/pi-roam-kit/testing";
import { AccountsConfig, AccountsRuntime } from "../contract.server.ts";
import { AccountConnection } from "../contract.ts";
import { DirectoryClientError, fetchDirectorySnapshot } from "../idp-client.ts";
import { ACCOUNTS_PROVIDER, accountsPlugin } from "../plugin.ts";

const PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

interface MockUser {
  readonly subject: string;
  readonly name: string;
  readonly disabled?: boolean;
  readonly groups?: readonly string[];
}

interface MockGroup {
  readonly id: string;
  readonly name: string;
  readonly members?: readonly string[];
}

type MockDirectoryMode =
  | {
      readonly kind: "ok";
      readonly users: readonly MockUser[];
      readonly groups: readonly MockGroup[];
    }
  | { readonly kind: "redirect"; readonly location: string }
  | { readonly kind: "error"; readonly status: number };

interface MockDirectoryHandle {
  readonly url: string;
  readonly setMode: (next: MockDirectoryMode) => void;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function handleMockDirectoryRequest(
  req: IncomingMessage,
  res: ServerResponse,
  requiredToken: string,
  mode: MockDirectoryMode,
): void {
  if (mode.kind === "redirect") {
    res.writeHead(302, { location: mode.location });
    res.end();
    return;
  }
  const auth = req.headers.authorization ?? "";
  if (requiredToken.length > 0 && auth !== `Bearer ${requiredToken}`) {
    sendJson(res, 401, { error: "unauthorized" });
    return;
  }
  switch (mode.kind) {
    case "error": {
      sendJson(res, mode.status, { error: "unavailable" });
      return;
    }
    case "ok": {
      if (req.url === "/v1/users") {
        sendJson(res, 200, { users: mode.users });
        return;
      }
      if (req.url === "/v1/groups") {
        sendJson(res, 200, { groups: mode.groups });
        return;
      }
      res.writeHead(404);
      res.end();
      return;
    }
  }
}

async function withMockDirectory<T>(
  requiredToken: string,
  initialMode: MockDirectoryMode,
  fn: (dir: MockDirectoryHandle) => Promise<T>,
): Promise<T> {
  let mode = initialMode;
  const server: Server = createServer((req, res) => {
    handleMockDirectoryRequest(req, res, requiredToken, mode);
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  try {
    return await fn({
      url: `http://127.0.0.1:${addr.port}`,
      setMode: (next) => {
        mode = next;
      },
    });
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
}

const ENV_KEYS = [
  "PI_ROAM_PUBLIC_URL",
  "PI_ROAM_ACCOUNTS_OWNER",
  "PI_ROAM_ACCOUNTS_DIRECTORY_URL",
  "PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN",
  "PI_ROAM_ACCOUNTS_DIRECTORY_SCOPE",
  "PI_ROAM_ACCOUNTS_ACCESS_MIRROR_URL",
  "PI_ROAM_ACCOUNTS_ACCESS_SECRET",
  "PI_ROAM_ACCOUNTS_PROXY_SECRET",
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

describe("Slice 2 — External Directory Roster & Group Sync", () => {
  it("rejects redirects in idp-client.ts", async () => {
    await withMockDirectory(
      "dir-secret",
      { kind: "redirect", location: "https://evil.example.com/steal" },
      async (dir) => {
        await assert.rejects(
          fetchDirectorySnapshot(dir.url, "dir-secret", "", ctx),
          DirectoryClientError,
        );
      },
    );
  });

  it("rejects unauthorized responses in idp-client.ts", async () => {
    await withMockDirectory(
      "dir-secret",
      { kind: "ok", users: [{ subject: "alice@example.com", name: "Alice" }], groups: [] },
      async (dir) => {
        await assert.rejects(
          fetchDirectorySnapshot(dir.url, "wrong-token", "", ctx),
          (err: unknown) => err instanceof DirectoryClientError && err.status === 401,
        );
      },
    );
  });

  it("syncs users and groups, updates renamed users cleanly, revokes disabled users, and fails closed on disconnect", async () => {
    const initialGroups: readonly MockGroup[] = [
      { id: "eng", name: "Engineering", members: ["alice@example.com"] },
      { id: "ops", name: "Operations", members: ["bob@example.com"] },
    ];
    await withMockDirectory(
      "dir-token-123",
      {
        kind: "ok",
        users: [
          { subject: "owner@example.com", name: "Machine Owner", groups: ["eng"] },
          { subject: "alice@example.com", name: "Alice Original", groups: ["eng"] },
          { subject: "bob@example.com", name: "Bob Builder" },
        ],
        groups: initialGroups,
      },
      async (dir) => {
        await withEnv(
          {
            PI_ROAM_PUBLIC_URL: "https://pi-roam.mist-walleye.ts.net",
            PI_ROAM_ACCOUNTS_OWNER: "owner@example.com",
            PI_ROAM_ACCOUNTS_DIRECTORY_URL: dir.url,
            PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN: "dir-token-123",
            PI_ROAM_ACCOUNTS_DIRECTORY_SCOPE: "tailnet",
            PI_ROAM_ACCOUNTS_ENABLED: "true",
          },
          async () => {
            const staged = await stagePlugin({ root: PLUGIN_ROOT, prefix: "pi-roam-accounts-" });
            const server = await testServer({ plugins: [staged.dir] }, ctx);
            try {
              const runtime = await server.host.get(AccountsRuntime, {}, ctx);
              const groupSources = await server.host.registry(PluginGroupSources, ctx);
              const flow = await server.host.get(SignInFlow, {}, ctx);
              const people = await server.host.get(People, {}, ctx);
              const signIns = await server.host.get(SignIns, {}, ctx);

              await until(
                groupSources,
                (sources) =>
                  [...sources.values()].some(
                    (entry) =>
                      entry.value.kind === "verified" &&
                      entry.value.source.plugin === accountsPlugin.name &&
                      entry.value.source.scope === "tailnet",
                  ),
                ctx,
              );

              const alicePersonId = await flow.personOf(
                { provider: ACCOUNTS_PROVIDER, subject: "alice@example.com" },
                ctx,
              );
              const bobPersonId = await flow.personOf(
                { provider: ACCOUNTS_PROVIDER, subject: "bob@example.com" },
                ctx,
              );
              assert.ok(alicePersonId !== null, "expected Alice to be synced into Pi Roam people");
              assert.ok(bobPersonId !== null, "expected Bob to be synced into Pi Roam people");
              assert.equal(
                (await people.named({ person: alicePersonId }, ctx))?.name,
                "Alice Original",
              );

              const ownerSynced = await flow.personOf(
                { provider: ACCOUNTS_PROVIDER, subject: "owner@example.com" },
                ctx,
              );
              assert.equal(
                ownerSynced,
                null,
                "owner identity must be excluded from synced roster people",
              );

              const bobIssued = await signIns.issue(
                {
                  person: bobPersonId,
                  name: "Bob Builder",
                  provider: ACCOUNTS_PROVIDER,
                  subject: "bob@example.com",
                  label: "Tailscale · Bob",
                  kind: "browser",
                },
                ctx,
              );
              assert.notEqual(await signIns.verify(bobIssued.token, ctx), null);

              dir.setMode({
                kind: "ok",
                users: [
                  { subject: "owner@example.com", name: "Machine Owner", groups: ["eng"] },
                  { subject: "alice@example.com", name: "Alice Renamed", groups: ["eng"] },
                  { subject: "bob@example.com", name: "Bob Builder", disabled: true },
                ],
                groups: initialGroups,
              });
              const syncResult = await runtime.syncNow({}, ctx);
              assert.equal(syncResult.ok, true);
              assert.equal(syncResult.syncedUsers, 2);
              assert.equal(syncResult.syncedGroups, 2);

              const aliceAfter = await flow.personOf(
                { provider: ACCOUNTS_PROVIDER, subject: "alice@example.com" },
                ctx,
              );
              assert.equal(aliceAfter, alicePersonId);
              assert.equal(
                (await people.named({ person: alicePersonId }, ctx))?.name,
                "Alice Renamed",
              );

              assert.equal(
                await signIns.verify(bobIssued.token, ctx),
                null,
                "disabled directory user must have active sign-ins revoked",
              );

              const config = await server.host.get(AccountsConfig, {}, ctx);
              const seededConnection = (await server.host.registry(PluginGroupSources, ctx)).value;
              assert.ok(
                [...seededConnection.values()].some(
                  (s) => s.value.source.plugin === accountsPlugin.name,
                ),
              );

              await config.applyPolicy(
                {
                  enabled: false,
                  publicUrl: "https://pi-roam.mist-walleye.ts.net",
                  ownerIdentity: "owner@example.com",
                  autoProvision: "person",
                  directoryUrl: dir.url,
                  directoryScope: "tailnet",
                  accessMirrorUrl: "",
                  syncIntervalSeconds: "300",
                },
                ctx,
              );

              await until(
                groupSources,
                (sources) =>
                  ![...sources.values()].some(
                    (entry) => entry.value.source.plugin === accountsPlugin.name,
                  ),
                ctx,
              );
              await until(runtime.health, (h) => h.status === "disabled", ctx);
              assert.equal(AccountConnection.name, "igouss.accounts.connection");
            } finally {
              await server.close(ctx);
              await staged.cleanup();
            }
          },
        );
      },
    );
  });
});

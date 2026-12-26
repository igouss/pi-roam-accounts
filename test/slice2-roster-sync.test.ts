import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, it } from "node:test";
import { BACKGROUND_CONTEXT as ctx, until } from "@earendil-works/pi-roam/v1";
import { People, PluginGroupSources } from "@earendil-works/pi-roam/v1/server";
import { SignInFlow, SignIns } from "@earendil-works/pi-roam/v1/server/sign-in";
import { testServer } from "@earendil-works/pi-roam/v1/testing";
import { AccountsConfig, AccountsRuntime } from "../contract.server.ts";
import { AccountConnection } from "../contract.ts";
import { DirectoryClientError, fetchDirectorySnapshot } from "../idp-client.ts";
import { ACCOUNTS_PROVIDER, accountsPlugin } from "../plugin.ts";
import { stagePlugin } from "./stage-plugin.ts";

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

interface MockDirectoryState {
  users: MockUser[];
  groups: MockGroup[];
  requiredToken: string;
  failStatus: number | null;
  redirect: boolean;
}

async function startMockDirectory(initial: MockDirectoryState): Promise<{
  readonly url: string;
  readonly state: MockDirectoryState;
  readonly close: () => Promise<void>;
}> {
  const state = initial;
  const server: Server = createServer((req, res) => {
    if (state.redirect) {
      res.writeHead(302, { location: "https://evil.example.com/steal" });
      res.end();
      return;
    }
    const auth = req.headers.authorization ?? "";
    if (state.requiredToken.length > 0 && auth !== `Bearer ${state.requiredToken}`) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    if (state.failStatus !== null) {
      res.writeHead(state.failStatus, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "unavailable" }));
      return;
    }
    if (req.url === "/v1/users") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ users: state.users }));
      return;
    }
    if (req.url === "/v1/groups") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ groups: state.groups }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    state,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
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

const savedEnv = new Map<string, string | undefined>();
for (const key of ENV_KEYS) {
  savedEnv.set(key, process.env[key]);
}

afterEach(() => {
  for (const key of ENV_KEYS) {
    process.env[key] = savedEnv.get(key) ?? "";
  }
});

describe("Slice 2 — External Directory Roster & Group Sync", () => {
  it("rejects redirects and unauthorized responses in idp-client.ts", async () => {
    const dir = await startMockDirectory({
      users: [{ subject: "alice@example.com", name: "Alice" }],
      groups: [],
      requiredToken: "dir-secret",
      failStatus: null,
      redirect: true,
    });
    try {
      await assert.rejects(
        fetchDirectorySnapshot(dir.url, "dir-secret", "", ctx),
        DirectoryClientError,
      );

      dir.state.redirect = false;
      await assert.rejects(
        fetchDirectorySnapshot(dir.url, "wrong-token", "", ctx),
        (err: unknown) => err instanceof DirectoryClientError && err.status === 401,
      );
    } finally {
      await dir.close();
    }
  });

  it("syncs users and groups, updates renamed users cleanly, revokes disabled users, and fails closed on disconnect", async () => {
    const dir = await startMockDirectory({
      users: [
        { subject: "owner@example.com", name: "Machine Owner", groups: ["eng"] },
        { subject: "alice@example.com", name: "Alice Original", groups: ["eng"] },
        { subject: "bob@example.com", name: "Bob Builder" },
      ],
      groups: [
        { id: "eng", name: "Engineering", members: ["alice@example.com"] },
        { id: "ops", name: "Operations", members: ["bob@example.com"] },
      ],
      requiredToken: "dir-token-123",
      failStatus: null,
      redirect: false,
    });

    process.env.PI_ROAM_PUBLIC_URL = "https://pi-roam.mist-walleye.ts.net";
    process.env.PI_ROAM_ACCOUNTS_OWNER = "owner@example.com";
    process.env.PI_ROAM_ACCOUNTS_DIRECTORY_URL = dir.url;
    process.env.PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN = "dir-token-123";
    process.env.PI_ROAM_ACCOUNTS_DIRECTORY_SCOPE = "tailnet";
    process.env.PI_ROAM_ACCOUNTS_ENABLED = "true";

    const staged = await stagePlugin();
    const server = await testServer({ plugins: [staged.dir] }, ctx);
    try {
      const runtime = await server.host.get(AccountsRuntime, {}, ctx);
      const groupSources = await server.host.registry(PluginGroupSources, ctx);
      const flow = await server.host.get(SignInFlow, {}, ctx);
      const people = await server.host.get(People, {}, ctx);
      const signIns = await server.host.get(SignIns, {}, ctx);

      // Wait for initial background roster sync to mark the plugin group source verified.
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
      assert.equal((await people.named({ person: alicePersonId }, ctx))?.name, "Alice Original");

      // Owner must be excluded from synced directory people.
      const ownerSynced = await flow.personOf(
        { provider: ACCOUNTS_PROVIDER, subject: "owner@example.com" },
        ctx,
      );
      assert.equal(ownerSynced, null, "owner identity must be excluded from synced roster people");

      // Issue an active sign-in for Bob so we can verify disabled-user revocation.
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

      // Rename Alice and disable Bob in the external directory, then trigger syncNow.
      dir.state.users = [
        { subject: "owner@example.com", name: "Machine Owner", groups: ["eng"] },
        { subject: "alice@example.com", name: "Alice Renamed", groups: ["eng"] },
        { subject: "bob@example.com", name: "Bob Builder", disabled: true },
      ];
      const syncResult = await runtime.syncNow({}, ctx);
      assert.equal(syncResult.ok, true);
      assert.equal(syncResult.syncedUsers, 2);
      assert.equal(syncResult.syncedGroups, 2);

      // Verify Alice kept the same PersonId and updated her display name cleanly.
      const aliceAfter = await flow.personOf(
        { provider: ACCOUNTS_PROVIDER, subject: "alice@example.com" },
        ctx,
      );
      assert.equal(aliceAfter, alicePersonId);
      assert.equal((await people.named({ person: alicePersonId }, ctx))?.name, "Alice Renamed");

      // Verify Bob's sign-in was immediately revoked when marked disabled in the directory.
      assert.equal(
        await signIns.verify(bobIssued.token, ctx),
        null,
        "disabled directory user must have active sign-ins revoked",
      );

      // Verify failing closed: disabling the connection suspends external group access immediately.
      const config = await server.host.get(AccountsConfig, {}, ctx);
      const seededConnection = (await server.host.registry(PluginGroupSources, ctx)).value;
      assert.ok(
        [...seededConnection.values()].some((s) => s.value.source.plugin === accountsPlugin.name),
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
          ![...sources.values()].some((entry) => entry.value.source.plugin === accountsPlugin.name),
        ctx,
      );
      await until(runtime.health, (h) => h.status === "disabled", ctx);
      assert.equal(AccountConnection.name, "igouss.accounts.connection");
    } finally {
      await server.close(ctx);
      await staged.cleanup();
      await dir.close();
    }
  });
});

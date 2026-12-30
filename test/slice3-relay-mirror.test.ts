import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { BACKGROUND_CONTEXT as ctx } from "@earendil-works/pi-roam/v1";
import { SignInFlow, SignIns } from "@earendil-works/pi-roam/v1/server/sign-in";
import { person as makePerson, testServer, thingsStore } from "@earendil-works/pi-roam/v1/testing";
import { stagePlugin } from "@igouss/pi-roam-kit/testing";
import { PROXY_SECRET_HEADER } from "../auth.ts";
import { ACCOUNTS_PROVIDER } from "../plugin.ts";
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

describe("Slice 3 — RelayedIdentities and Access Mirroring", () => {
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
});

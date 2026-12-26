import assert from "node:assert/strict";
import { dirname, resolve } from "node:path";
import { afterEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as ctx, defineFacet, until } from "@earendil-works/pi-roam/v1";
import {
  type HttpRequest,
  type PageHeadScript,
  PageHeadScripts,
  PublicAddresses,
} from "@earendil-works/pi-roam/v1/server";
import { SignInFlow, SignInProviders, SignIns } from "@earendil-works/pi-roam/v1/server/sign-in";
import {
  builtInPlugin,
  type KindServer,
  kindServer,
  owner as machineOwner,
  pluginFacet,
  testServer,
} from "@earendil-works/pi-roam/v1/testing";
import { PROXY_SECRET_HEADER } from "../auth.ts";
import { AccountConnection } from "../contract.ts";
import { ACCOUNTS_PROVIDER, accountsPlugin } from "../plugin.ts";
import accountsServer from "../server.ts";
import { stagePlugin } from "./stage-plugin.ts";

const PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC_HOST = "pi-roam.mist-walleye.ts.net";
const PUBLIC_URL = `https://${PUBLIC_HOST}`;

const ENV_KEYS = [
  "PI_ROAM_PUBLIC_URL",
  "PI_ROAM_ACCOUNTS_OWNER",
  "PI_ROAM_ACCOUNTS_AUTO_PROVISION",
  "PI_ROAM_ACCOUNTS_PROXY_SECRET",
  "PI_ROAM_ACCOUNTS_ACCESS_SECRET",
  "PI_ROAM_ACCOUNTS_ENABLED",
] as const;

const savedEnv = new Map<string, string | undefined>();
for (const key of ENV_KEYS) {
  savedEnv.set(key, process.env[key]);
}

const hostRegistriesFacet = defineFacet((host) => {
  host.serve(PageHeadScripts, {
    compose: (entries) => JSON.stringify(entries.map((entry) => entry.value)),
  });
});

let srv: KindServer<typeof AccountConnection> | undefined;

afterEach(async () => {
  await srv?.close();
  srv = undefined;
  for (const key of ENV_KEYS) {
    const prev = savedEnv.get(key);
    process.env[key] = prev ?? "";
  }
});

async function startSlice1Server(env: Partial<Record<(typeof ENV_KEYS)[number], string>>) {
  for (const key of ENV_KEYS) {
    process.env[key] = env[key] ?? "";
  }
  const signIn = await pluginFacet(builtInPlugin("sign-in"), "server", ctx);
  srv = await kindServer(
    { name: accountsPlugin.name, root: PLUGIN_ROOT, server: accountsServer },
    AccountConnection,
    ctx,
    [signIn, { name: "test.host-registries", facet: hostRegistriesFacet }],
  );
  const providers = await srv.host.registry(SignInProviders, ctx);
  await until(providers, (map) => map.has(ACCOUNTS_PROVIDER), ctx);
  return srv;
}

function makeRequest(
  method: string,
  path: string,
  headers: Record<string, string>,
  body?: unknown,
): HttpRequest {
  const encoded =
    body === undefined ? new Uint8Array() : new TextEncoder().encode(JSON.stringify(body));
  return {
    method,
    path,
    query: new URLSearchParams(),
    url: new URL(`http://127.0.0.1:8799${path}`),
    headers: new Headers(headers),
    body: encoded,
    params: {},
    nonce: "test-nonce",
    provenance: { kind: "remote", host: PUBLIC_HOST },
    json: async () => (body === undefined ? null : body),
    text: async () => new TextDecoder().decode(encoded),
    bytes: async () => encoded,
  } as unknown as HttpRequest;
}

describe("Slice 1 — Auth, SignInProviders, and PublicAddresses", () => {
  it("registers SignInProviders, PublicAddresses, and signedOut PageHeadScripts", async () => {
    const server = await startSlice1Server({
      PI_ROAM_PUBLIC_URL: PUBLIC_URL,
      PI_ROAM_ACCOUNTS_OWNER: "owner@example.com",
    });

    const providers = (await server.host.registry(SignInProviders, ctx)).value;
    assert.ok(providers.has(ACCOUNTS_PROVIDER), "expected accounts sign-in provider");

    const addresses = (await server.host.registry(PublicAddresses, ctx)).value;
    assert.deepEqual(addresses, [
      {
        kind: "relay",
        base: PUBLIC_URL,
        joinUrl: `${PUBLIC_URL}/_pi-roam/invite`,
      },
    ]);

    const scripts = JSON.parse(
      (await server.host.registry(PageHeadScripts, ctx)).value,
    ) as PageHeadScript[];
    const autoScript = scripts.find(
      (entry) => entry.when === "signedOut" && entry.source.includes(PUBLIC_HOST),
    );
    assert.ok(autoScript !== undefined, "expected signedOut PageHeadScripts contribution");
  });

  it("issues verifiable tokens for owner and auto-provisioned users via POST /auto", async () => {
    const server = await startSlice1Server({
      PI_ROAM_PUBLIC_URL: PUBLIC_URL,
      PI_ROAM_ACCOUNTS_OWNER: "owner@example.com",
      PI_ROAM_ACCOUNTS_AUTO_PROVISION: "person",
      PI_ROAM_ACCOUNTS_PROXY_SECRET: "proxy-secret-1",
    });

    const provider = (await server.host.registry(SignInProviders, ctx)).value.get(
      ACCOUNTS_PROVIDER,
    );
    assert.ok(provider !== undefined);
    const postAuto = provider.routes["POST /auto"];
    assert.ok(postAuto !== undefined);

    const owner = await machineOwner(server, ctx);
    const ownerRes = await server.host.root(
      (callCtx) =>
        postAuto(
          makeRequest("POST", "/_pi-roam/sign-in/accounts/auto", {
            host: `${PUBLIC_HOST}:443`,
            origin: PUBLIC_URL,
            "sec-fetch-site": "same-origin",
            "tailscale-user-login": "owner@example.com",
            "tailscale-user-name": "Owner Name",
            [PROXY_SECRET_HEADER]: "proxy-secret-1",
          }),
          callCtx,
        ),
      ctx,
    );
    assert.equal(ownerRes.kind, "json");
    assert.equal(ownerRes.status, 200);
    const ownerBody = ownerRes.value as { readonly token: string; readonly role: string };
    assert.equal(ownerBody.role, "owner");

    const signIns = await server.host.get(SignIns, {}, ctx);
    const ownerPrincipal = await signIns.verify(ownerBody.token, ctx);
    assert.equal(ownerPrincipal?.kind, "person");
    if (ownerPrincipal?.kind === "person") {
      assert.equal(ownerPrincipal.person, owner.person);
    }

    const userRes = await server.host.root(
      (callCtx) =>
        postAuto(
          makeRequest("POST", "/_pi-roam/sign-in/accounts/auto", {
            host: PUBLIC_HOST,
            origin: PUBLIC_URL,
            "sec-fetch-site": "same-origin",
            "tailscale-user-login": "alice@example.com",
            "tailscale-user-name": "Alice",
            [PROXY_SECRET_HEADER]: "proxy-secret-1",
          }),
          callCtx,
        ),
      ctx,
    );
    assert.equal(userRes.kind, "json");
    assert.equal(userRes.status, 200);
    const userBody = userRes.value as {
      readonly token: string;
      readonly role: string;
      readonly person: string;
    };
    assert.equal(userBody.role, "user");
    assert.notEqual(userBody.person, owner.person);

    const userPrincipal = await signIns.verify(userBody.token, ctx);
    assert.equal(userPrincipal?.kind, "person");
    if (userPrincipal?.kind === "person") {
      assert.equal(userPrincipal.person, userBody.person);
    }
  });

  it("returns 403 for wrong Host, forged Origin, or wrong proxy secret", async () => {
    const server = await startSlice1Server({
      PI_ROAM_PUBLIC_URL: PUBLIC_URL,
      PI_ROAM_ACCOUNTS_OWNER: "owner@example.com",
      PI_ROAM_ACCOUNTS_PROXY_SECRET: "proxy-secret-1",
    });

    const provider = (await server.host.registry(SignInProviders, ctx)).value.get(
      ACCOUNTS_PROVIDER,
    );
    const postAuto = provider?.routes["POST /auto"];
    assert.ok(postAuto !== undefined);

    const wrongHost = await server.host.root(
      (callCtx) =>
        postAuto(
          makeRequest("POST", "/_pi-roam/sign-in/accounts/auto", {
            host: "evil.example.com",
            "tailscale-user-login": "owner@example.com",
            [PROXY_SECRET_HEADER]: "proxy-secret-1",
          }),
          callCtx,
        ),
      ctx,
    );
    assert.equal(wrongHost.kind, "json");
    assert.equal(wrongHost.status, 403);

    const forgedOrigin = await server.host.root(
      (callCtx) =>
        postAuto(
          makeRequest("POST", "/_pi-roam/sign-in/accounts/auto", {
            host: PUBLIC_HOST,
            origin: "https://evil.example.com",
            "sec-fetch-site": "cross-site",
            "tailscale-user-login": "owner@example.com",
            [PROXY_SECRET_HEADER]: "proxy-secret-1",
          }),
          callCtx,
        ),
      ctx,
    );
    assert.equal(forgedOrigin.kind, "json");
    assert.equal(forgedOrigin.status, 403);

    const forgedSecret = await server.host.root(
      (callCtx) =>
        postAuto(
          makeRequest("POST", "/_pi-roam/sign-in/accounts/auto", {
            host: PUBLIC_HOST,
            "tailscale-user-login": "owner@example.com",
            [PROXY_SECRET_HEADER]: "wrong-secret",
          }),
          callCtx,
        ),
      ctx,
    );
    assert.equal(forgedSecret.kind, "json");
    assert.equal(forgedSecret.status, 403);
  });

  it("rejects unprovisioned users with 403 when autoProvision is 'none'", async () => {
    const server = await startSlice1Server({
      PI_ROAM_PUBLIC_URL: PUBLIC_URL,
      PI_ROAM_ACCOUNTS_OWNER: "owner@example.com",
      PI_ROAM_ACCOUNTS_AUTO_PROVISION: "none",
    });

    const provider = (await server.host.registry(SignInProviders, ctx)).value.get(
      ACCOUNTS_PROVIDER,
    );
    const postAuto = provider?.routes["POST /auto"];
    assert.ok(postAuto !== undefined);

    const rejected = await server.host.root(
      (callCtx) =>
        postAuto(
          makeRequest("POST", "/_pi-roam/sign-in/accounts/auto", {
            host: PUBLIC_HOST,
            "tailscale-user-login": "stranger@example.com",
            "tailscale-user-name": "Stranger",
          }),
          callCtx,
        ),
      ctx,
    );
    assert.equal(rejected.kind, "json");
    assert.equal(rejected.status, 403);
    assert.deepEqual(rejected.value, { error: "forbidden", reason: "unknown" });

    // Pre-synced / identified users still sign in when autoProvision is "none".
    const flow = await server.host.get(SignInFlow, {}, ctx);
    const bob = await server.person("Bob");
    await flow.identify(
      { provider: ACCOUNTS_PROVIDER, subject: "bob@example.com", person: bob.person },
      ctx,
    );

    const allowed = await server.host.root(
      (callCtx) =>
        postAuto(
          makeRequest("POST", "/_pi-roam/sign-in/accounts/auto", {
            host: PUBLIC_HOST,
            "tailscale-user-login": "bob@example.com",
            "tailscale-user-name": "Bob",
          }),
          callCtx,
        ),
      ctx,
    );
    assert.equal(allowed.kind, "json");
    assert.equal(allowed.status, 200);
  });

  it("revokes active sign-ins via authenticated POST /revoke webhook on a real testServer and refuses unauthenticated calls", async () => {
    process.env.PI_ROAM_PUBLIC_URL = PUBLIC_URL;
    process.env.PI_ROAM_ACCOUNTS_OWNER = "owner@example.com";
    process.env.PI_ROAM_ACCOUNTS_ACCESS_SECRET = "webhook-secret";
    process.env.PI_ROAM_ACCOUNTS_AUTO_PROVISION = "person";

    const staged = await stagePlugin();
    const realServer = await testServer({ plugins: [staged.dir] }, ctx);
    try {
      const providers = await realServer.host.registry(SignInProviders, ctx);
      await until(providers, (map) => map.has(ACCOUNTS_PROVIDER), ctx);
      const provider = providers.value.get(ACCOUNTS_PROVIDER);
      const postAuto = provider?.routes["POST /auto"];
      const postRevoke = provider?.routes["POST /revoke"];
      assert.ok(postAuto !== undefined && postRevoke !== undefined);

      const loginRes = await realServer.host.root(
        (callCtx) =>
          postAuto(
            makeRequest("POST", "/_pi-roam/sign-in/accounts/auto", {
              host: PUBLIC_HOST,
              "tailscale-user-login": "carol@example.com",
              "tailscale-user-name": "Carol",
            }),
            callCtx,
          ),
        ctx,
      );
      assert.equal(loginRes.kind, "json");
      assert.equal(loginRes.status, 200);
      const token = (loginRes.value as { readonly token: string }).token;

      const signIns = await realServer.host.get(SignIns, {}, ctx);
      assert.notEqual(await signIns.verify(token, ctx), null);

      const unauth = await realServer.host.root(
        (callCtx) =>
          postRevoke(
            makeRequest(
              "POST",
              "/_pi-roam/sign-in/accounts/revoke",
              {},
              { subject: "carol@example.com" },
            ),
            callCtx,
          ),
        ctx,
      );
      assert.equal(unauth.kind, "json");
      assert.equal(unauth.status, 401);

      const revoked = await realServer.host.root(
        (callCtx) =>
          postRevoke(
            makeRequest(
              "POST",
              "/_pi-roam/sign-in/accounts/revoke",
              { authorization: "Bearer webhook-secret" },
              { subject: "carol@example.com" },
            ),
            callCtx,
          ),
        ctx,
      );
      assert.equal(revoked.kind, "json");
      assert.equal(revoked.status, 200);
      assert.equal(
        await signIns.verify(token, ctx),
        null,
        "revoked identity token must fail verify",
      );
    } finally {
      await realServer.close(ctx);
      await staged.cleanup();
    }
  });
});

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  buildAutoSignInScript,
  buildSignInStartHtml,
  constantTimeEqual,
  decideTailscaleSignIn,
  evaluateForwardAuth,
  extractRelayedIdentity,
  hostnameOf,
  normalizeEndpointUrl,
  normalizePublicUrl,
  PROXY_SECRET_HEADER,
  RELAY_ADMISSION_HEADER,
  RELAY_PRINCIPAL_HEADER,
  verifyRelayedRequest,
} from "../auth.ts";
import {
  ACCOUNTS_ADMISSION_PROVIDER,
  ACCOUNTS_OWNER_PROVIDER,
  ACCOUNTS_PROVIDER,
} from "../plugin.ts";

describe("auth.ts pure verification logic", () => {
  it("normalizes public origins and rejects non-https non-loopback or credentialed URLs", () => {
    assert.equal(
      normalizePublicUrl("https://pi.mist-walleye.ts.net/"),
      "https://pi.mist-walleye.ts.net",
    );
    assert.equal(normalizePublicUrl("http://127.0.0.1:8799"), "http://127.0.0.1:8799");
    assert.equal(normalizePublicUrl(""), "");
    assert.equal(normalizePublicUrl("http://pi.example.com"), null);
    assert.equal(normalizePublicUrl("https://user:pass@pi.example.com"), null);
    assert.equal(normalizePublicUrl("https://pi.example.com/path"), null);
    assert.equal(normalizePublicUrl("javascript:alert(1)"), null);
  });

  it("normalizes external API URLs and rejects embedded credentials or bad schemes", () => {
    assert.equal(
      normalizeEndpointUrl("https://dir.internal.ts.net/api/"),
      "https://dir.internal.ts.net/api",
    );
    assert.equal(normalizeEndpointUrl("http://127.0.0.1:9000/"), "http://127.0.0.1:9000");
    assert.equal(normalizeEndpointUrl("https://user:pass@dir.internal.ts.net"), null);
    assert.equal(normalizeEndpointUrl("file:///etc/passwd"), null);
  });

  it("extracts hostnames and rejects multi-value or control-character Host headers", () => {
    assert.equal(hostnameOf("Pi.Mist-Walleye.ts.net:443"), "pi.mist-walleye.ts.net");
    assert.equal(hostnameOf("a.example.com, b.example.com"), "");
    assert.equal(hostnameOf("evil.com\r\nX-Injected: 1"), "");
    assert.equal(hostnameOf(null), "");
  });

  it("compares secrets in constant time and rejects empty values", () => {
    assert.equal(constantTimeEqual("secret-123", "secret-123"), true);
    assert.equal(constantTimeEqual("secret-123", "secret-124"), false);
    assert.equal(constantTimeEqual("short", "much-longer-secret"), false);
    assert.equal(constantTimeEqual("", ""), false);
  });

  it("allows owner and non-owner Tailscale Serve logins and enforces host, CSRF, and proxy secret", () => {
    const basePolicy = {
      enabled: true,
      publicUrl: "https://pi.mist-walleye.ts.net",
      ownerIdentity: "owner@example.com",
      autoProvision: "person" as const,
      expectedProxySecret: "shared-secret",
    };

    const ownerDecision = decideTailscaleSignIn(
      {
        host: "pi.mist-walleye.ts.net:443",
        origin: "https://pi.mist-walleye.ts.net",
        secFetchSite: "same-origin",
        login: "OWNER@example.com",
        name: "Machine Owner",
        proxySecret: "shared-secret",
      },
      basePolicy,
    );
    assert.equal(ownerDecision.kind, "allow");
    assert.equal(ownerDecision.role, "owner");
    assert.equal(ownerDecision.provider, ACCOUNTS_OWNER_PROVIDER);

    const userDecision = decideTailscaleSignIn(
      {
        host: "pi.mist-walleye.ts.net",
        origin: "https://pi.mist-walleye.ts.net",
        secFetchSite: "same-origin",
        login: "alice@example.com",
        name: "Alice",
        proxySecret: "shared-secret",
      },
      basePolicy,
    );
    assert.equal(userDecision.kind, "allow");
    assert.equal(userDecision.role, "user");
    assert.equal(userDecision.provider, ACCOUNTS_PROVIDER);
    assert.equal(userDecision.makes, "person");

    assert.deepEqual(
      decideTailscaleSignIn(
        {
          host: "evil.example.com",
          origin: null,
          secFetchSite: null,
          login: "alice@example.com",
          name: "Alice",
          proxySecret: "shared-secret",
        },
        basePolicy,
      ),
      { kind: "deny", reason: "host_not_allowed" },
    );

    assert.deepEqual(
      decideTailscaleSignIn(
        {
          host: "pi.mist-walleye.ts.net",
          origin: "https://attacker.example",
          secFetchSite: "cross-site",
          login: "alice@example.com",
          name: "Alice",
          proxySecret: "shared-secret",
        },
        basePolicy,
      ),
      { kind: "deny", reason: "origin_not_allowed" },
    );

    assert.deepEqual(
      decideTailscaleSignIn(
        {
          host: "pi.mist-walleye.ts.net",
          origin: null,
          secFetchSite: null,
          login: "alice@example.com",
          name: "Alice",
          proxySecret: "wrong-secret",
        },
        basePolicy,
      ),
      { kind: "deny", reason: "invalid_proxy_secret" },
    );

    assert.deepEqual(
      decideTailscaleSignIn(
        {
          host: "pi.mist-walleye.ts.net",
          origin: null,
          secFetchSite: null,
          login: "",
          name: "Alice",
          proxySecret: "shared-secret",
        },
        basePolicy,
      ),
      { kind: "deny", reason: "missing_identity" },
    );
  });

  it("verifies HttpRelay requests only when secret and x-forwarded-host match", () => {
    const valid = new Headers({
      [PROXY_SECRET_HEADER]: "relay-secret",
      "x-forwarded-host": "pi.mist-walleye.ts.net",
    });
    assert.deepEqual(
      verifyRelayedRequest(valid, true, "https://pi.mist-walleye.ts.net", "relay-secret"),
      { origin: "https://pi.mist-walleye.ts.net" },
    );

    const forgedHost = new Headers({
      [PROXY_SECRET_HEADER]: "relay-secret",
      "x-forwarded-host": "evil.example.com",
    });
    assert.equal(
      verifyRelayedRequest(forgedHost, true, "https://pi.mist-walleye.ts.net", "relay-secret"),
      undefined,
    );

    const forgedSecret = new Headers({
      [PROXY_SECRET_HEADER]: "wrong",
      "x-forwarded-host": "pi.mist-walleye.ts.net",
    });
    assert.equal(
      verifyRelayedRequest(forgedSecret, true, "https://pi.mist-walleye.ts.net", "relay-secret"),
      undefined,
    );
  });

  it("extracts relayed identities and blocks spoofed owner escalation", () => {
    assert.deepEqual(
      extractRelayedIdentity(
        new Headers({ "tailscale-user-login": "owner@example.com" }),
        "owner@example.com",
      ),
      { kind: "owner", provider: ACCOUNTS_OWNER_PROVIDER, subject: "owner@example.com" },
    );
    assert.deepEqual(
      extractRelayedIdentity(
        new Headers({
          "tailscale-user-login": "mallory@example.com",
          [RELAY_PRINCIPAL_HEADER]: "owner",
        }),
        "owner@example.com",
      ),
      undefined,
    );
    assert.deepEqual(
      extractRelayedIdentity(
        new Headers({
          [RELAY_PRINCIPAL_HEADER]: "joining",
          [RELAY_ADMISSION_HEADER]: "adm-123",
        }),
        "owner@example.com",
      ),
      { kind: "joining", provider: ACCOUNTS_ADMISSION_PROVIDER, subject: "adm-123" },
    );
  });

  it("evaluates forward-auth checks against owner, mirrored users, and admissions", () => {
    const snapshot = { users: ["alice@example.com"], admissions: ["adm-1"] };
    assert.deepEqual(
      evaluateForwardAuth(
        new Headers({
          authorization: "Bearer fwd-secret",
          "tailscale-user-login": "owner@example.com",
        }),
        new URLSearchParams(),
        true,
        "owner@example.com",
        snapshot,
        "fwd-secret",
      ),
      { kind: "allow", role: "owner", subject: "owner@example.com" },
    );
    assert.deepEqual(
      evaluateForwardAuth(
        new Headers({
          authorization: "Bearer fwd-secret",
          "tailscale-user-login": "alice@example.com",
        }),
        new URLSearchParams(),
        true,
        "owner@example.com",
        snapshot,
        "fwd-secret",
      ),
      { kind: "allow", role: "user", subject: "alice@example.com" },
    );
    assert.deepEqual(
      evaluateForwardAuth(
        new Headers({
          authorization: "Bearer fwd-secret",
          "tailscale-user-login": "revoked@example.com",
        }),
        new URLSearchParams(),
        true,
        "owner@example.com",
        snapshot,
        "fwd-secret",
      ),
      { kind: "deny", reason: "no_access" },
    );
    assert.deepEqual(
      evaluateForwardAuth(
        new Headers({ authorization: "Bearer fwd-secret", [RELAY_ADMISSION_HEADER]: "adm-1" }),
        new URLSearchParams(),
        true,
        "owner@example.com",
        snapshot,
        "fwd-secret",
      ),
      { kind: "allow", role: "admission", subject: "adm-1" },
    );
    assert.deepEqual(
      evaluateForwardAuth(
        new Headers({
          authorization: "Bearer bad-secret",
          "tailscale-user-login": "alice@example.com",
        }),
        new URLSearchParams(),
        true,
        "owner@example.com",
        snapshot,
        "fwd-secret",
      ),
      { kind: "unauthorized", reason: "invalid_secret" },
    );
  });

  it("renders safe head scripts and GET /start confirmation HTML without minting tokens", () => {
    const script = buildAutoSignInScript("pi.mist-walleye.ts.net");
    assert.ok(script.includes("pi.mist-walleye.ts.net"));
    assert.ok(script.includes("/_pi-roam/sign-in/accounts/auto"));

    const html = buildSignInStartHtml("/_pi-roam/sign-in/accounts/auto", "nonce-xyz");
    assert.ok(html.includes('nonce="nonce-xyz"'));
    assert.ok(html.includes('method: "POST"'));
  });
});

import { timingSafeEqual } from "node:crypto";
import { SIGN_IN_STORAGE } from "@earendil-works/pi-roam/v1";
import type { RelayedIdentity } from "@earendil-works/pi-roam/v1/server/sign-in";
import type { AccessSnapshot } from "./contract.server.ts";
import type { AutoProvisionPolicy } from "./contract.ts";
import {
  ACCOUNTS_ADMISSION_PROVIDER,
  ACCOUNTS_OWNER_PROVIDER,
  ACCOUNTS_PROVIDER,
} from "./plugin.ts";

/** Header carrying the shared proxy verification secret (for Tailscale Serve / authenticating proxy). */
export const PROXY_SECRET_HEADER = "x-pi-accounts-secret";

/** Header naming the relayed principal kind (`owner`, `user`, `admission`, `joining`). */
export const RELAY_PRINCIPAL_HEADER = "x-pi-accounts-principal";

/** Header naming an explicit relayed subject override (falls back to `tailscale-user-login`). */
export const RELAY_SUBJECT_HEADER = "x-pi-accounts-subject";

/** Header naming a guest admission ID on relayed requests. */
export const RELAY_ADMISSION_HEADER = "x-pi-accounts-admission";

/** Request header subset inspected for direct Tailscale Serve sign-in decisions. */
export interface TailscaleSignInInput {
  readonly host: string | null;
  readonly origin: string | null;
  readonly secFetchSite: string | null;
  readonly login: string | null;
  readonly name: string | null;
  readonly proxySecret: string | null;
}

/** Policy governing Tailscale Serve sign-in evaluation. */
export interface TailscaleSignInPolicy {
  readonly enabled: boolean;
  readonly publicUrl: string;
  readonly ownerIdentity: string;
  readonly autoProvision: AutoProvisionPolicy;
  readonly expectedProxySecret: string | undefined;
}

/** Pure outcome of evaluating a Tailscale Serve sign-in request. */
export type TailscaleSignInDecision =
  | {
      readonly kind: "allow";
      readonly role: "owner";
      readonly provider: string;
      readonly subject: string;
      readonly name: string;
      readonly label: string;
    }
  | {
      readonly kind: "allow";
      readonly role: "user";
      readonly provider: string;
      readonly subject: string;
      readonly name: string;
      readonly label: string;
      readonly makes: AutoProvisionPolicy;
    }
  | {
      readonly kind: "deny";
      readonly reason:
        | "disabled"
        | "host_not_allowed"
        | "origin_not_allowed"
        | "invalid_proxy_secret"
        | "missing_identity"
        | "invalid_identity";
    };

/** Pure outcome of a reverse-proxy `forward_auth` / `ext_authz` access check. */
export type ForwardAuthDecision =
  | {
      readonly kind: "allow";
      readonly role: "owner" | "user" | "admission";
      readonly subject: string;
    }
  | {
      readonly kind: "unauthorized";
      readonly reason: "secret_not_configured" | "invalid_secret";
    }
  | {
      readonly kind: "deny";
      readonly reason: "disabled" | "missing_identity" | "no_access";
    };

const CONTROL_CHARS_PATTERN = /[\p{Cc}\p{Cf}]/u;

/** Constant-time UTF-8 string comparison; returns `false` if either value is empty. */
export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length === 0 || b.length === 0) {
    return false;
  }
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  if (left.length !== right.length) {
    // Compare against self to keep constant-time primitive executed before rejecting length mismatch.
    timingSafeEqual(left, left);
    return false;
  }
  return timingSafeEqual(left, right);
}

/** Extracts the lowercase hostname from a `Host` header, rejecting multi-value or malformed headers. */
export function hostnameOf(hostHeader: string | null): string {
  if (hostHeader === null) {
    return "";
  }
  const trimmed = hostHeader.trim();
  if (trimmed.length === 0 || trimmed.includes(",") || CONTROL_CHARS_PATTERN.test(trimmed)) {
    return "";
  }
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1) {
      return "";
    }
    return trimmed.slice(0, closeIdx + 1).toLowerCase();
  }
  const colonIdx = trimmed.indexOf(":");
  const host = colonIdx === -1 ? trimmed : trimmed.slice(0, colonIdx);
  return host.trim().toLowerCase();
}

/** Validates and normalizes a public origin (`https://...` or loopback `http://...`). */
export function normalizePublicUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return "";
  }
  if (CONTROL_CHARS_PATTERN.test(trimmed)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    return null;
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    return null;
  }
  if (parsed.pathname !== "/" && parsed.pathname !== "") {
    return null;
  }
  const isHttps = parsed.protocol === "https:";
  const isLoopbackHttp =
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "localhost" ||
      parsed.hostname === "[::1]");
  if (!(isHttps || isLoopbackHttp)) {
    return null;
  }
  return parsed.origin;
}

/** Validates and normalizes an external API URL (`http://` or `https://`, no embedded credentials). */
export function normalizeEndpointUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return "";
  }
  if (CONTROL_CHARS_PATTERN.test(trimmed)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return null;
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    return null;
  }
  if (parsed.hash.length > 0) {
    return null;
  }
  return parsed.href.replace(/\/+$/, "");
}

/** Returns the normalized lowercase hostname of a configured public origin, or `""`. */
export function publicHostnameOf(publicUrl: string): string {
  const normalized = normalizePublicUrl(publicUrl);
  if (normalized === null || normalized.length === 0) {
    return "";
  }
  return new URL(normalized).hostname.toLowerCase();
}

/** Returns the normalized `host` (`hostname[:port]`) of a configured public origin, or `""`. */
export function publicHostOf(publicUrl: string): string {
  const normalized = normalizePublicUrl(publicUrl);
  if (normalized === null || normalized.length === 0) {
    return "";
  }
  return new URL(normalized).host.toLowerCase();
}

/** Normalizes an external subject / login identifier; returns `null` if invalid or containing control chars. */
export function normalizeSubject(raw: string | null | undefined): string | null {
  if (raw === null || raw === undefined) {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 256 || CONTROL_CHARS_PATTERN.test(trimmed)) {
    return null;
  }
  return trimmed;
}

/** Returns whether `subject` matches the configured `ownerIdentity` (case-insensitive exact match). */
export function isOwnerSubject(subject: string, ownerIdentity: string): boolean {
  const normalizedOwner = ownerIdentity.trim().toLowerCase();
  if (normalizedOwner.length === 0) {
    return false;
  }
  return subject.trim().toLowerCase() === normalizedOwner;
}

/** Validates CSRF `Origin` and `Sec-Fetch-Site` headers for state-changing POST sign-in routes. */
export function isCsrfOriginAllowed(
  originHeader: string | null,
  secFetchSite: string | null,
  allowedOrigin: string,
): boolean {
  if (secFetchSite !== null) {
    const normalizedSite = secFetchSite.trim().toLowerCase();
    if (normalizedSite !== "same-origin" && normalizedSite !== "none") {
      return false;
    }
  }
  if (originHeader !== null) {
    const normalizedOrigin = originHeader.trim().toLowerCase();
    if (normalizedOrigin !== allowedOrigin.trim().toLowerCase()) {
      return false;
    }
  }
  return true;
}

function checkTailscaleBoundary(
  input: TailscaleSignInInput,
  policy: TailscaleSignInPolicy,
): TailscaleSignInDecision | null {
  if (!policy.enabled) {
    return { kind: "deny", reason: "disabled" };
  }
  const normalizedOrigin = normalizePublicUrl(policy.publicUrl);
  if (normalizedOrigin === null || normalizedOrigin.length === 0) {
    return { kind: "deny", reason: "host_not_allowed" };
  }
  const allowedHostname = new URL(normalizedOrigin).hostname.toLowerCase();
  const reqHost = hostnameOf(input.host);
  if (reqHost.length === 0 || reqHost !== allowedHostname) {
    return { kind: "deny", reason: "host_not_allowed" };
  }
  if (!isCsrfOriginAllowed(input.origin, input.secFetchSite, normalizedOrigin)) {
    return { kind: "deny", reason: "origin_not_allowed" };
  }
  if (policy.expectedProxySecret !== undefined && policy.expectedProxySecret.length > 0) {
    const provided = input.proxySecret?.trim() ?? "";
    if (!constantTimeEqual(provided, policy.expectedProxySecret)) {
      return { kind: "deny", reason: "invalid_proxy_secret" };
    }
  }
  return null;
}

/**
 * Pure decision function for Tailscale Serve interactive/auto sign-in (`POST /auto`).
 * Never trusts spoofable headers unless the request matches the configured public host,
 * passes CSRF checks, and satisfies the proxy shared secret whenever one is configured.
 */
export function decideTailscaleSignIn(
  input: TailscaleSignInInput,
  policy: TailscaleSignInPolicy,
): TailscaleSignInDecision {
  const denied = checkTailscaleBoundary(input, policy);
  if (denied !== null) {
    return denied;
  }

  if (input.login === null || input.login.trim().length === 0) {
    return { kind: "deny", reason: "missing_identity" };
  }
  const subject = normalizeSubject(input.login);
  if (subject === null) {
    return { kind: "deny", reason: "invalid_identity" };
  }

  const rawName = input.name?.trim() ?? "";
  const safeName =
    rawName.length > 0 && !CONTROL_CHARS_PATTERN.test(rawName)
      ? rawName.slice(0, 200)
      : subject.slice(0, 200);
  const label = `Tailscale · ${safeName}`;

  if (isOwnerSubject(subject, policy.ownerIdentity)) {
    return {
      kind: "allow",
      role: "owner",
      provider: ACCOUNTS_OWNER_PROVIDER,
      subject,
      name: safeName,
      label,
    };
  }

  return {
    kind: "allow",
    role: "user",
    provider: ACCOUNTS_PROVIDER,
    subject,
    name: safeName,
    label,
    makes: policy.autoProvision,
  };
}

/**
 * Pure verifier for Chord's `HttpRelay.verify(request)`.
 * Chord invokes this only for forwarded requests arriving on loopback.
 * Requires a configured shared proxy secret and matching `x-forwarded-host`.
 */
export function verifyRelayedRequest(
  headers: Headers,
  enabled: boolean,
  publicUrl: string,
  expectedProxySecret: string | undefined,
): { readonly origin: string } | undefined {
  if (!enabled) {
    return undefined;
  }
  if (expectedProxySecret === undefined || expectedProxySecret.length === 0) {
    return undefined;
  }
  const normalizedOrigin = normalizePublicUrl(publicUrl);
  if (normalizedOrigin === null || normalizedOrigin.length === 0) {
    return undefined;
  }
  const presented = headers.get(PROXY_SECRET_HEADER)?.trim() ?? "";
  if (!constantTimeEqual(presented, expectedProxySecret)) {
    return undefined;
  }
  const forwardedHost = headers.get("x-forwarded-host")?.trim().toLowerCase() ?? "";
  const expectedHost = new URL(normalizedOrigin).host.toLowerCase();
  const expectedHostname = new URL(normalizedOrigin).hostname.toLowerCase();
  if (
    forwardedHost.length === 0 ||
    (forwardedHost !== expectedHost && hostnameOf(forwardedHost) !== expectedHostname)
  ) {
    return undefined;
  }
  return { origin: normalizedOrigin };
}

/**
 * Maps verified relayed headers to a Pi Roam `RelayedIdentity`.
 * Called only after Chord has verified the request's provenance through `HttpRelay`.
 */
export function extractRelayedIdentity(
  headers: Headers,
  ownerIdentity: string,
): RelayedIdentity | undefined {
  const principal = headers.get(RELAY_PRINCIPAL_HEADER)?.trim().toLowerCase() ?? "";
  const admission = normalizeSubject(headers.get(RELAY_ADMISSION_HEADER));

  if (principal === "joining") {
    return admission === null
      ? undefined
      : { kind: "joining", provider: ACCOUNTS_ADMISSION_PROVIDER, subject: admission };
  }
  if (principal === "admission") {
    return admission === null
      ? undefined
      : { kind: "admission", provider: ACCOUNTS_ADMISSION_PROVIDER, subject: admission };
  }

  const login =
    normalizeSubject(headers.get("tailscale-user-login")) ??
    normalizeSubject(headers.get(RELAY_SUBJECT_HEADER));
  if (login === null) {
    if (admission !== null) {
      return { kind: "admission", provider: ACCOUNTS_ADMISSION_PROVIDER, subject: admission };
    }
    return undefined;
  }

  if (isOwnerSubject(login, ownerIdentity)) {
    return { kind: "owner", provider: ACCOUNTS_OWNER_PROVIDER, subject: login };
  }
  if (principal === "owner") {
    // Reject spoofed `principal: owner` when the verified login does not match the configured owner.
    return undefined;
  }
  return { kind: "identity", provider: ACCOUNTS_PROVIDER, subject: login };
}

/** Extracts a bearer token or `x-pi-accounts-secret` header from an incoming HTTP request. */
export function extractSharedSecret(headers: Headers): string {
  const direct = headers.get(PROXY_SECRET_HEADER)?.trim();
  if (direct !== undefined && direct.length > 0) {
    return direct;
  }
  const auth = headers.get("authorization")?.trim() ?? "";
  const match = /^Bearer\s+(\S+)$/i.exec(auth);
  return match?.[1] ?? "";
}

/**
 * Pure verifier for the reverse-proxy `forward_auth` / `ext_authz` endpoint.
 * Answers whether a given external user or guest admission currently holds access to this Pi.
 */
export function evaluateForwardAuth(
  headers: Headers,
  query: URLSearchParams,
  enabled: boolean,
  ownerIdentity: string,
  snapshot: AccessSnapshot,
  expectedSecret: string | undefined,
): ForwardAuthDecision {
  if (expectedSecret === undefined || expectedSecret.length === 0) {
    return { kind: "unauthorized", reason: "secret_not_configured" };
  }
  const presented = extractSharedSecret(headers);
  if (!constantTimeEqual(presented, expectedSecret)) {
    return { kind: "unauthorized", reason: "invalid_secret" };
  }
  if (!enabled) {
    return { kind: "deny", reason: "disabled" };
  }

  const admission =
    normalizeSubject(headers.get(RELAY_ADMISSION_HEADER)) ??
    normalizeSubject(query.get("admission"));
  if (admission !== null) {
    if (snapshot.admissions.includes(admission)) {
      return { kind: "allow", role: "admission", subject: admission };
    }
    return { kind: "deny", reason: "no_access" };
  }

  const user =
    normalizeSubject(headers.get("tailscale-user-login")) ??
    normalizeSubject(headers.get("x-forwarded-user")) ??
    normalizeSubject(query.get("user"));
  if (user === null) {
    return { kind: "deny", reason: "missing_identity" };
  }
  if (isOwnerSubject(user, ownerIdentity)) {
    return { kind: "allow", role: "owner", subject: user };
  }
  if (snapshot.users.includes(user)) {
    return { kind: "allow", role: "user", subject: user };
  }
  return { kind: "deny", reason: "no_access" };
}

/** Builds the `signedOut` head script that performs frictionless Tailscale Serve auto sign-in. */
export function buildAutoSignInScript(allowedHost: string): string {
  if (allowedHost.length === 0) {
    return "";
  }
  return `(function(){
  if (location.hostname.toLowerCase() !== ${JSON.stringify(allowedHost.toLowerCase())}) return;
  if (location.pathname.indexOf("/_pi-roam/") === 0 || location.pathname.indexOf("/_p4/") === 0) return;
  try {
    if (localStorage.getItem(${JSON.stringify(SIGN_IN_STORAGE)})) return;
    if (sessionStorage.getItem("pi.accounts-auto-tried") === "1") return;
    sessionStorage.setItem("pi.accounts-auto-tried", "1");
  } catch (_) { return; }
  fetch("/_pi-roam/sign-in/accounts/auto", { method: "POST", credentials: "same-origin" })
    .then(function(r) { return r.ok ? r.json() : null; })
    .then(function(data) {
      if (data && typeof data.token === "string" && data.token.length > 0) {
        localStorage.setItem(${JSON.stringify(SIGN_IN_STORAGE)}, data.token);
        sessionStorage.removeItem("pi.accounts-auto-tried");
        location.replace(location.href);
      }
    })
    .catch(function() {});
})();`;
}

/**
 * Renders the interactive `GET /_pi-roam/sign-in/accounts/start` HTML page.
 * Never issues a token on GET; requires an explicit POST via the form/button.
 */
export function buildSignInStartHtml(postPath: string, nonce: string): string {
  return [
    "<!doctype html>",
    '<html lang="en">',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    "<title>Sign in to Pi Roam</title>",
    "<main>",
    "<h1>Sign in to Pi Roam</h1>",
    '<p id="status">Confirm sign-in with your Tailscale account.</p>',
    '<button id="sign-in-btn" type="button">Sign in</button>',
    "</main>",
    `<script nonce="${nonce}">`,
    'const btn = document.getElementById("sign-in-btn");',
    'const status = document.getElementById("status");',
    'btn.addEventListener("click", function () {',
    "  btn.disabled = true;",
    '  status.textContent = "Signing in...";',
    `  fetch(${JSON.stringify(postPath)}, { method: "POST", credentials: "same-origin" })`,
    "    .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })",
    "    .then(function (res) {",
    "      if (res.ok && res.data && typeof res.data.token === 'string') {",
    `        localStorage.setItem(${JSON.stringify(SIGN_IN_STORAGE)}, res.data.token);`,
    '        location.replace("/");',
    "        return;",
    "      }",
    "      btn.disabled = false;",
    '      status.textContent = (res.data && res.data.error) || "Sign-in refused.";',
    "    })",
    '    .catch(function () { btn.disabled = false; status.textContent = "Sign-in failed."; });',
    "});",
    "</script>",
    "</html>",
  ].join("\n");
}

/** Renders the signed-out landing page used by `RelayedIdentities.leave`. */
export function buildSignedOutHtml(): string {
  return [
    "<!doctype html>",
    '<html lang="en">',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    "<title>Signed out</title>",
    "<main>",
    "<h1>Signed out</h1>",
    "<p>You have been signed out of Pi Roam.</p>",
    "</main>",
    "</html>",
  ].join("\n");
}

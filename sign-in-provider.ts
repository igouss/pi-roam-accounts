import {
  type Ctx,
  contribute,
  type FacetHost,
  type PiRoamPrincipal,
} from "@earendil-works/pi-roam/v1";
import {
  Http,
  type HttpRequest,
  type HttpResponse,
  PageHeadScripts,
  People,
  PublicAddresses,
} from "@earendil-works/pi-roam/v1/server";
import { SignInFlow, SignInProviders, SignIns } from "@earendil-works/pi-roam/v1/server/sign-in";
import {
  buildAutoSignInScript,
  buildSignedOutHtml,
  buildSignInStartHtml,
  constantTimeEqual,
  decideTailscaleSignIn,
  extractSharedSecret,
  normalizePublicUrl,
  normalizeSubject,
  PROXY_SECRET_HEADER,
  publicHostnameOf,
} from "./auth.ts";
import { AccountsConfig } from "./contract.server.ts";
import { messages } from "./messages.ts";
import {
  ACCOUNTS_ADMISSION_PROVIDER,
  ACCOUNTS_OWNER_PROVIDER,
  ACCOUNTS_PROVIDER,
  accountsPlugin,
} from "./plugin.ts";

const NO_STORE = { "cache-control": "no-store" } as const;

function extractBearerToken(request: HttpRequest): string | undefined {
  const header = request.headers.get("authorization");
  if (header === null) {
    return undefined;
  }
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  return match?.[1];
}

async function readSecretOrUndefined(
  config: { secret(args: { slot: string }, ctx: Ctx): Promise<string> },
  slot: "directoryToken" | "accessSecret" | "proxySecret",
  ctx: Ctx,
): Promise<string | undefined> {
  const value = await config.secret({ slot }, ctx);
  return value.length > 0 ? value : undefined;
}

async function isRevokeAuthorized(
  config: { secret(args: { slot: string }, ctx: Ctx): Promise<string> },
  headers: Headers,
  ctx: Ctx,
): Promise<boolean> {
  const accessSecret = await readSecretOrUndefined(config, "accessSecret", ctx);
  const directoryToken = await readSecretOrUndefined(config, "directoryToken", ctx);
  const presented = extractSharedSecret(headers);
  return (
    (accessSecret !== undefined && constantTimeEqual(presented, accessSecret)) ||
    (directoryToken !== undefined && constantTimeEqual(presented, directoryToken))
  );
}

async function parseRevokePayload(
  request: HttpRequest,
): Promise<
  | { readonly kind: "ok"; readonly provider: string; readonly subject: string }
  | { readonly kind: "error"; readonly response: HttpResponse }
> {
  let payload: unknown;
  try {
    payload = await request.json();
  } catch {
    return {
      kind: "error",
      response: { kind: "json", status: 400, headers: NO_STORE, value: { error: "invalid_json" } },
    };
  }
  if (typeof payload !== "object" || payload === null) {
    return {
      kind: "error",
      response: {
        kind: "json",
        status: 400,
        headers: NO_STORE,
        value: { error: "invalid_payload" },
      },
    };
  }
  const record = payload as { readonly subject?: unknown; readonly provider?: unknown };
  const subject = typeof record.subject === "string" ? normalizeSubject(record.subject) : null;
  if (subject === null) {
    return {
      kind: "error",
      response: {
        kind: "json",
        status: 400,
        headers: NO_STORE,
        value: { error: "invalid_subject" },
      },
    };
  }
  const provider =
    typeof record.provider === "string" && record.provider.trim().length > 0
      ? record.provider.trim()
      : ACCOUNTS_PROVIDER;
  return { kind: "ok", provider, subject };
}

/**
 * Registers the `accounts` sign-in provider, companion owner/admission provider titles,
 * `PublicAddresses` contribution, allowed `Http.hosts`, and `signedOut` auto-sign-in head script.
 */
export function serveSignInProvider(host: FacetHost<PiRoamPrincipal>): void {
  contribute(host, accountsPlugin.id("sign-in-provider"), (self) => {
    const config = self.get(AccountsConfig, {});

    self.contribute(SignInProviders, {
      name: ACCOUNTS_PROVIDER,
      title: messages.message("providerTitle"),
      routes: {
        "GET /start": (request): Promise<HttpResponse> => {
          const settings = config.settings.value;
          if (!settings.enabled) {
            return Promise.resolve({
              kind: "json",
              status: 403,
              headers: NO_STORE,
              value: { error: "disabled" },
            });
          }
          return Promise.resolve({
            kind: "html",
            status: 200,
            headers: NO_STORE,
            body: buildSignInStartHtml("/_pi-roam/sign-in/accounts/auto", request.nonce),
          });
        },

        "POST /auto": async (request, ctx): Promise<HttpResponse> => {
          const settings = config.settings.value;
          const expectedProxySecret = await readSecretOrUndefined(config, "proxySecret", ctx);
          const decision = decideTailscaleSignIn(
            {
              host: request.headers.get("host"),
              origin: request.headers.get("origin"),
              secFetchSite: request.headers.get("sec-fetch-site"),
              login: request.headers.get("tailscale-user-login"),
              name: request.headers.get("tailscale-user-name"),
              proxySecret: request.headers.get(PROXY_SECRET_HEADER),
            },
            {
              enabled: settings.enabled,
              publicUrl: settings.publicUrl,
              ownerIdentity: settings.ownerIdentity,
              autoProvision: settings.autoProvision,
              expectedProxySecret,
            },
          );

          if (decision.kind === "deny") {
            return {
              kind: "json",
              status: 403,
              headers: NO_STORE,
              value: { error: "forbidden", reason: decision.reason },
            };
          }

          if (decision.role === "owner") {
            const people = await ctx.get(People, {});
            const owner = await people.owner({}, ctx);
            const flow = await ctx.get(SignInFlow, {});
            await flow.identify(
              {
                provider: decision.provider,
                subject: decision.subject,
                person: owner.person,
              },
              ctx,
            );
            const signIns = await ctx.get(SignIns, {});
            const issued = await signIns.issue(
              {
                person: owner.person,
                name: owner.name,
                provider: decision.provider,
                subject: decision.subject,
                label: decision.label,
                kind: "browser",
              },
              ctx,
            );
            return {
              kind: "json",
              status: 200,
              headers: NO_STORE,
              value: { token: issued.token, role: "owner", person: owner.person },
            };
          }

          const flow = await ctx.get(SignInFlow, {});
          const completed = await flow.complete(
            {
              provider: decision.provider,
              subject: decision.subject,
              name: decision.name,
              makes: decision.makes,
              label: decision.label,
              kind: "browser",
            },
            ctx,
          );

          if (completed.kind !== "signed-in") {
            return {
              kind: "json",
              status: 403,
              headers: NO_STORE,
              value: { error: "forbidden", reason: completed.reason },
            };
          }

          return {
            kind: "json",
            status: 200,
            headers: NO_STORE,
            value: {
              token: completed.issued.token,
              role: "user",
              person: completed.person,
            },
          };
        },

        "GET /logout": (): Promise<HttpResponse> =>
          Promise.resolve({
            kind: "html",
            status: 200,
            headers: NO_STORE,
            body: buildSignedOutHtml(),
          }),

        "POST /logout": async (request, ctx): Promise<HttpResponse> => {
          const bearer = extractBearerToken(request);
          if (bearer !== undefined) {
            const signIns = await ctx.get(SignIns, {});
            const principal = await signIns.verify(bearer, ctx);
            if (principal?.kind === "person" && principal.signIn !== undefined) {
              await signIns.revoke({ person: principal.person, signIn: principal.signIn }, ctx);
            }
          }
          return {
            kind: "json",
            status: 200,
            headers: NO_STORE,
            value: { ok: true },
          };
        },

        "POST /revoke": async (request, ctx): Promise<HttpResponse> => {
          const authorized = await isRevokeAuthorized(config, request.headers, ctx);
          if (!authorized) {
            return {
              kind: "json",
              status: 401,
              headers: NO_STORE,
              value: { error: "unauthorized" },
            };
          }

          const parsed = await parseRevokePayload(request);
          if (parsed.kind === "error") {
            return parsed.response;
          }

          const flow = await ctx.get(SignInFlow, {});
          await flow.revokeIdentity({ provider: parsed.provider, subject: parsed.subject }, ctx);

          return {
            kind: "json",
            status: 200,
            headers: NO_STORE,
            value: {
              ok: true,
              revoked: true,
              provider: parsed.provider,
              subject: parsed.subject,
            },
          };
        },
      },
    });

    self.contribute(
      PublicAddresses,
      self.derive([config.settings], ([settings]) => {
        if (!settings.enabled) {
          return null;
        }
        const origin = normalizePublicUrl(settings.publicUrl);
        if (origin === null || origin.length === 0) {
          return null;
        }
        return {
          kind: "relay" as const,
          base: origin,
          joinUrl: `${origin}/_pi-roam/invite`,
        };
      }),
    );

    self.contribute(
      Http,
      self.derive([config.settings], ([settings]) => {
        if (!settings.enabled) {
          return { hosts: [] };
        }
        const hostname = publicHostnameOf(settings.publicUrl);
        return { hosts: hostname.length > 0 ? [hostname] : [] };
      }),
    );

    self.contribute(
      PageHeadScripts,
      self.derive([config.settings], ([settings]) => ({
        when: "signedOut" as const,
        source: settings.enabled ? buildAutoSignInScript(publicHostnameOf(settings.publicUrl)) : "",
      })),
    );
  });

  // Companion provider titles so owner and guest-admission sign-in rows display clear labels.
  contribute(host, accountsPlugin.id("owner-provider-title"), (self) => {
    self.contribute(SignInProviders, {
      name: ACCOUNTS_OWNER_PROVIDER,
      title: messages.message("ownerProviderTitle"),
      routes: {},
    });
  });

  contribute(host, accountsPlugin.id("admission-provider-title"), (self) => {
    self.contribute(SignInProviders, {
      name: ACCOUNTS_ADMISSION_PROVIDER,
      title: messages.message("admissionProviderTitle"),
      routes: {},
    });
  });
}

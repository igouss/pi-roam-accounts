import {
  type Context,
  type Ctx,
  contribute,
  type FacetHost,
  type PersonId,
  PI_WORKSPACE,
  type PiRoamPrincipal,
  reportError,
  sleep,
  until,
  withAbortSignal,
} from "@earendil-works/pi-roam/v1";
import {
  Http,
  type HttpRelay,
  type HttpResponse,
  People,
  type PluginGroupSource,
  PluginGroupSources,
  RolePersons,
} from "@earendil-works/pi-roam/v1/server";
import {
  RelayedIdentities,
  type RelayedIdentity,
  SignInFlow,
  SignIns,
} from "@earendil-works/pi-roam/v1/server/sign-in";
import {
  evaluateForwardAuth,
  extractRelayedIdentity,
  isOwnerSubject,
  verifyRelayedRequest,
} from "./auth.ts";
import {
  type AccessSnapshot,
  AccountsConfig,
  AccountsRuntime,
  ReportedAccess,
} from "./contract.server.ts";
import {
  type AccountSettings,
  type ConnectionHealth,
  type ConnectionStatus,
  DEFAULT_CONNECTION_HEALTH,
  type IdentityAuditRow,
} from "./contract.ts";
import { DirectoryClientError, fetchDirectorySnapshot, pushAccessSnapshot } from "./idp-client.ts";
import {
  ACCOUNTS_ADMISSION_PROVIDER,
  ACCOUNTS_OWNER_PROVIDER,
  ACCOUNTS_PROVIDER,
  ACCOUNTS_RELAY_NAME,
  ACCOUNTS_RELAY_ROUTE,
  accountsPlugin,
} from "./plugin.ts";
import { type RosterPassResult, runRosterSyncLoop, runRosterSyncPass } from "./roster-sync.ts";

const MAX_IDENTITIES = 100_000;
const MAX_SIGN_INS = 100_000;
const MIRROR_WAIT_MS = 5_000;
const MIRROR_RETRY_MS = 5_000;
const NO_STORE = { "cache-control": "no-store" } as const;

/** Computes sorted non-owner subjects whose Pi Roam person currently holds a role. */
export function computeMirroredUsers(
  identities: readonly { readonly subject: string; readonly person: PersonId }[],
  rolePersons: readonly PersonId[],
  ownerIdentity: string,
): string[] {
  const allowedPersons = new Set(rolePersons);
  const subjects = new Set<string>();
  for (const row of identities) {
    if (!allowedPersons.has(row.person)) {
      continue;
    }
    if (isOwnerSubject(row.subject, ownerIdentity)) {
      continue;
    }
    subjects.add(row.subject);
  }
  return [...subjects].sort();
}

/** Computes sorted unique guest admission subjects with at least one active sign-in. */
export function computeMirroredAdmissions(
  admissionSignIns: readonly { readonly subject: string }[],
): string[] {
  const subjects = new Set<string>();
  for (const row of admissionSignIns) {
    subjects.add(row.subject);
  }
  return [...subjects].sort();
}

/** Serves `ReportedAccess` on `host`, reactively observing `RolePersons`, identities, and admissions. */
export function serveReportedAccess(host: FacetHost<PiRoamPrincipal>): void {
  host.serve(ReportedAccess, (_params, self) => {
    const config = self.get(AccountsConfig, {});
    const identities = self.liveQuery(
      self.get(SignInFlow, {}).identities.ofProvider,
      { provider: ACCOUNTS_PROVIDER },
      { first: MAX_IDENTITIES },
    );
    const roles = self.get(RolePersons, { workspace: PI_WORKSPACE }).persons;
    const admissions = self.liveQuery(
      self.get(SignIns, {}).rows.ofProvider,
      { provider: ACCOUNTS_ADMISSION_PROVIDER },
      { first: MAX_SIGN_INS },
    );

    self.on(identities, ({ value }, ctx) => {
      if (value.more) {
        reportError(
          "igouss.accounts: identity count exceeded access mirror limit",
          MAX_IDENTITIES,
          ctx,
        );
      }
    });
    self.on(admissions, ({ value }, ctx) => {
      if (value.more) {
        reportError(
          "igouss.accounts: admission sign-in count exceeded access mirror limit",
          MAX_SIGN_INS,
          ctx,
        );
      }
    });

    return {
      snapshot: self.derive(
        [identities, roles, admissions, config.settings],
        ([idPage, rolePersons, admPage, settings]): AccessSnapshot => ({
          users: computeMirroredUsers(idPage.rows, rolePersons, settings.ownerIdentity),
          admissions: computeMirroredAdmissions(admPage.rows),
        }),
      ),
    };
  });
}

function serializeSnapshot(snapshot: AccessSnapshot): string {
  return JSON.stringify({ users: snapshot.users, admissions: snapshot.admissions });
}

function deriveHealthStatus(
  settings: AccountSettings,
  rosterError: string | null,
  mirrorError: string | null,
  hasSynced: boolean,
  hasMirrored: boolean,
): ConnectionStatus {
  if (!settings.enabled) {
    return "disabled";
  }
  const hasDirectory = settings.directoryUrl.length > 0;
  const hasMirror = settings.accessMirrorUrl.length > 0;
  if (!(hasDirectory || hasMirror)) {
    return "idle";
  }
  if (rosterError !== null && mirrorError !== null) {
    return "error";
  }
  if (rosterError !== null || mirrorError !== null) {
    return hasSynced || hasMirrored ? "degraded" : "error";
  }
  return hasSynced || hasMirrored ? "healthy" : "idle";
}

function mirrorConfigFingerprint(settings: AccountSettings): string {
  return JSON.stringify([settings.enabled, settings.accessMirrorUrl, settings.hasAccessSecret]);
}

async function executeMirrorPush(
  settings: AccountSettings,
  snapshot: AccessSnapshot,
  readSecret: (ctx: Context) => Promise<string>,
  ctx: Context,
): Promise<{ readonly ok: true } | { readonly ok: false; readonly error: string | null }> {
  try {
    const rawSecret = await readSecret(ctx);
    const secret = rawSecret.length > 0 ? rawSecret : undefined;
    await pushAccessSnapshot(settings.accessMirrorUrl, secret, snapshot, ctx);
    return { ok: true };
  } catch (error) {
    if (ctx.abortSignal?.aborted) {
      return { ok: false, error: null };
    }
    return {
      ok: false,
      error:
        error instanceof DirectoryClientError
          ? error.message
          : "Could not push access snapshot to external gateway",
    };
  }
}

async function waitForMirrorChange(
  reportedSnapshot: { readonly value: AccessSnapshot },
  configSettings: { readonly value: AccountSettings },
  wakeMirror: { readonly value: number },
  snapshotKey: string,
  mirrorConfigKey: string,
  startWake: number,
  retryOnFailure: boolean,
  ctx: Context,
): Promise<boolean> {
  const waitController = new AbortController();
  const waitCtx = withAbortSignal(waitController.signal, ctx);
  try {
    const waits: Promise<unknown>[] = [
      until(
        reportedSnapshot as never,
        (next: AccessSnapshot) => serializeSnapshot(next) !== snapshotKey,
        waitCtx,
      ),
      until(
        configSettings as never,
        (next: AccountSettings) => mirrorConfigFingerprint(next) !== mirrorConfigKey,
        waitCtx,
      ),
      until(wakeMirror as never, (tick: number) => tick !== startWake, waitCtx),
    ];
    if (retryOnFailure) {
      waits.push(sleep(MIRROR_RETRY_MS, waitCtx));
    }
    await Promise.race(waits);
    return true;
  } catch {
    return false;
  } finally {
    waitController.abort();
  }
}

async function driveMirrorLoop(
  deps: {
    readonly reportedSnapshot: { readonly value: AccessSnapshot };
    readonly configSettings: { readonly value: AccountSettings };
    readonly wakeMirror: { readonly value: number };
    readonly pushMirrorOnce: (ctx: Context) => Promise<boolean>;
    readonly onDisabled: (snapshot: AccessSnapshot) => void;
  },
  ctx: Context,
): Promise<void> {
  let lastKey = "";
  let lastPushedSnapshot = "";

  while (!ctx.abortSignal?.aborted) {
    const settings = deps.configSettings.value;
    const snapshot = deps.reportedSnapshot.value;
    const mirrorConfigKey = mirrorConfigFingerprint(settings);
    const snapshotKey = serializeSnapshot(snapshot);
    const startWake = deps.wakeMirror.value;

    let ok = true;
    if (!settings.enabled || settings.accessMirrorUrl.length === 0) {
      lastKey = mirrorConfigKey;
      lastPushedSnapshot = "";
      deps.onDisabled(snapshot);
    } else if (mirrorConfigKey !== lastKey || snapshotKey !== lastPushedSnapshot) {
      ok = await deps.pushMirrorOnce(ctx);
      if (ok) {
        lastKey = mirrorConfigKey;
        lastPushedSnapshot = snapshotKey;
      }
    }

    const shouldContinue = await waitForMirrorChange(
      deps.reportedSnapshot,
      deps.configSettings,
      deps.wakeMirror,
      snapshotKey,
      mirrorConfigKey,
      startWake,
      !ok,
      ctx,
    );
    if (!shouldContinue) {
      return;
    }
  }
}

/**
 * Serves `AccountsRuntime` plus `PluginGroupSources`, `HttpRelay`, `RelayedIdentities`,
 * and the authenticated `/_pi-roam/accounts/forward-auth` endpoint.
 */
export function serveAccountsRuntime(host: FacetHost<PiRoamPrincipal>): void {
  let cachedProxySecret: string | undefined;

  host.serve(AccountsRuntime, (_params, self) => {
    const config = self.get(AccountsConfig, {});
    const reported = self.get(ReportedAccess, {});
    const flow = self.get(SignInFlow, {});
    const people = self.get(People, {});
    const signIns = self.get(SignIns, {});
    const roles = self.get(RolePersons, { workspace: PI_WORKSPACE }).persons;

    const groupSource = self.writable<PluginGroupSource | null>(null);
    const wakeRoster = self.writable(0);
    const wakeMirror = self.writable(0);
    const committedSnapshot = self.writable<AccessSnapshot>({ users: [], admissions: [] });
    const health = self.writable<ConnectionHealth>(DEFAULT_CONNECTION_HEALTH);

    const userIds = self.liveQuery(
      flow.identities.ofProvider,
      { provider: ACCOUNTS_PROVIDER },
      { first: 1_000 },
    );
    const ownerIds = self.liveQuery(
      flow.identities.ofProvider,
      { provider: ACCOUNTS_OWNER_PROVIDER },
      { first: 100 },
    );
    const admissionIds = self.liveQuery(
      flow.identities.ofProvider,
      { provider: ACCOUNTS_ADMISSION_PROVIDER },
      { first: 1_000 },
    );
    const userSignIns = self.liveQuery(
      signIns.rows.ofProvider,
      { provider: ACCOUNTS_PROVIDER },
      { first: 2_000 },
    );
    const ownerSignIns = self.liveQuery(
      signIns.rows.ofProvider,
      { provider: ACCOUNTS_OWNER_PROVIDER },
      { first: 200 },
    );
    const admissionSignIns = self.liveQuery(
      signIns.rows.ofProvider,
      { provider: ACCOUNTS_ADMISSION_PROVIDER },
      { first: 2_000 },
    );

    const identities = self.derive(
      [userIds, ownerIds, admissionIds, userSignIns, ownerSignIns, admissionSignIns, roles],
      ([uIds, oIds, aIds, uSigs, oSigs, aSigs, rolePersons]): IdentityAuditRow[] => {
        const roleSet = new Set(rolePersons);
        const signInCounts = new Map<string, number>();
        for (const row of [...uSigs.rows, ...oSigs.rows, ...aSigs.rows]) {
          const key = `${row.provider}\n${row.subject}`;
          signInCounts.set(key, (signInCounts.get(key) ?? 0) + 1);
        }

        const out: IdentityAuditRow[] = [];
        for (const row of [...oIds.rows, ...uIds.rows, ...aIds.rows]) {
          const key = `${row.provider}\n${row.subject}`;
          out.push({
            provider: row.provider,
            subject: row.subject,
            person: row.person,
            personName: row.subject,
            activeSignIns: signInCounts.get(key) ?? 0,
            hasRole: roleSet.has(row.person),
          });
        }
        return out;
      },
    );

    let lastSyncAt: number | null = null;
    let syncedUsers = 0;
    let syncedGroups = 0;
    let rosterError: string | null = null;
    let lastMirrorAt: number | null = null;
    let mirrorError: string | null = null;

    const publishHealth = () => {
      const settings = config.settings.value;
      const snap = reported.snapshot.value;
      const lastError = rosterError ?? mirrorError;
      health.set({
        status: deriveHealthStatus(
          settings,
          rosterError,
          mirrorError,
          lastSyncAt !== null,
          lastMirrorAt !== null,
        ),
        lastSyncAt,
        syncedUsers,
        syncedGroups,
        mirroredUsers: snap.users.length,
        mirroredAdmissions: snap.admissions.length,
        lastMirrorAt,
        lastError,
      });
    };

    const recordRosterPass = (result: RosterPassResult) => {
      if (result.ok) {
        rosterError = null;
        if (result.skipped !== true) {
          lastSyncAt = Date.now();
          syncedUsers = result.syncedUsers;
          syncedGroups = result.syncedGroups;
        }
      } else {
        rosterError = result.reason;
      }
      publishHealth();
    };

    const refreshProxySecret = async (ctx: Context) => {
      try {
        const value = await config.secret({ slot: "proxySecret" }, ctx);
        cachedProxySecret = value.length > 0 ? value : undefined;
      } catch {
        cachedProxySecret = undefined;
      }
    };

    const pushMirrorOnce = async (ctx: Context): Promise<boolean> => {
      const settings = config.settings.value;
      const snapshot = reported.snapshot.value;
      if (!settings.enabled || settings.accessMirrorUrl.length === 0) {
        mirrorError = null;
        committedSnapshot.set(snapshot);
        publishHealth();
        return true;
      }
      const outcome = await executeMirrorPush(
        settings,
        snapshot,
        (callCtx) => config.secret({ slot: "accessSecret" }, callCtx),
        ctx,
      );
      if (outcome.ok) {
        committedSnapshot.set(snapshot);
        lastMirrorAt = Date.now();
        mirrorError = null;
        publishHealth();
        return true;
      }
      if (outcome.error !== null) {
        mirrorError = outcome.error;
        publishHealth();
      }
      return false;
    };

    const runMirrorLoop = (ctx: Context) =>
      driveMirrorLoop(
        {
          reportedSnapshot: reported.snapshot,
          configSettings: config.settings,
          wakeMirror,
          pushMirrorOnce,
          onDisabled: (snapshot) => {
            committedSnapshot.set(snapshot);
            mirrorError = null;
            publishHealth();
          },
        },
        ctx,
      );

    self.contribute(PluginGroupSources, groupSource);

    self.on(reported.snapshot, () => {
      publishHealth();
    });
    self.on(config.settings, (_event, ctx) => {
      publishHealth();
      refreshProxySecret(ctx).catch(() => undefined);
    });

    self.onLive(async (ctx) => {
      await refreshProxySecret(ctx);
      publishHealth();
      await Promise.all([
        runRosterSyncLoop({ config, flow, people, groupSource }, wakeRoster, recordRosterPass, ctx),
        runMirrorLoop(ctx),
      ]);
    });

    const resolveNamedIdentities = async (
      ctx: Ctx<PiRoamPrincipal>,
    ): Promise<IdentityAuditRow[]> => {
      const current = identities.value;
      const named: IdentityAuditRow[] = [];
      for (const row of current) {
        const info = await people.named({ person: row.person }, ctx);
        named.push({
          ...row,
          personName: info?.name ?? row.personName,
        });
      }
      return named;
    };

    return {
      health: self.derive([health], ([now]) => now),
      identities,
      testConnection: async (_args, ctx) => {
        const settings = config.settings.value;
        if (settings.directoryUrl.length === 0) {
          return {
            ok: false,
            directoryOk: false,
            usersCount: 0,
            groupsCount: 0,
            error: "Directory URL is not configured.",
          };
        }
        try {
          const rawToken = await config.secret({ slot: "directoryToken" }, ctx);
          const bearer = rawToken.length > 0 ? rawToken : undefined;
          const snap = await fetchDirectorySnapshot(
            settings.directoryUrl,
            bearer,
            settings.ownerIdentity,
            ctx,
          );
          return {
            ok: true,
            directoryOk: true,
            usersCount: snap.activeMembers.length,
            groupsCount: snap.groups.length,
            error: null,
          };
        } catch (error) {
          return {
            ok: false,
            directoryOk: false,
            usersCount: 0,
            groupsCount: 0,
            error:
              error instanceof DirectoryClientError
                ? error.message
                : "Could not reach external directory API.",
          };
        }
      },
      syncNow: async (_args, ctx) => {
        const settings = config.settings.value;
        const rosterResult = await runRosterSyncPass(
          settings,
          { config, flow, people, groupSource },
          ctx,
        );
        recordRosterPass(rosterResult);
        const mirrorOk = await pushMirrorOnce(ctx);
        wakeRoster.set(wakeRoster.value + 1);
        wakeMirror.set(wakeMirror.value + 1);
        const snap = reported.snapshot.value;
        if (!rosterResult.ok) {
          return {
            ok: false,
            syncedUsers,
            syncedGroups,
            mirroredUsers: snap.users.length,
            mirroredAdmissions: snap.admissions.length,
            error: rosterResult.reason,
          };
        }
        return {
          ok: mirrorOk,
          syncedUsers: rosterResult.syncedUsers,
          syncedGroups: rosterResult.syncedGroups,
          mirroredUsers: snap.users.length,
          mirroredAdmissions: snap.admissions.length,
          error: mirrorOk ? null : mirrorError,
        };
      },
      revokeSubject: async ({ provider, subject }, ctx) => {
        const normalizedProvider = provider.trim() || ACCOUNTS_PROVIDER;
        await flow.revokeIdentity({ provider: normalizedProvider, subject }, ctx);
        await pushMirrorOnce(ctx);
        return { revoked: true, provider: normalizedProvider, subject };
      },
      listIdentities: async (_args, ctx) => resolveNamedIdentities(ctx),
      mirrorNow: async (_args, ctx) => {
        await pushMirrorOnce(ctx);
        return null;
      },
      waitForUserMirrored: async ({ subject }, ctx) => {
        const settings = config.settings.value;
        if (!settings.enabled || settings.accessMirrorUrl.length === 0) {
          return true;
        }
        wakeMirror.set(wakeMirror.value + 1);
        const bounded = withAbortSignal(AbortSignal.timeout(MIRROR_WAIT_MS), ctx);
        try {
          await until(committedSnapshot, (snap) => snap.users.includes(subject), bounded);
          return true;
        } catch {
          return false;
        }
      },
      waitForAdmissionMirrored: async ({ admission }, ctx) => {
        const settings = config.settings.value;
        if (!settings.enabled || settings.accessMirrorUrl.length === 0) {
          return true;
        }
        wakeMirror.set(wakeMirror.value + 1);
        const bounded = withAbortSignal(AbortSignal.timeout(MIRROR_WAIT_MS), ctx);
        try {
          await until(committedSnapshot, (snap) => snap.admissions.includes(admission), bounded);
          return true;
        } catch {
          return false;
        }
      },
    };
  });

  // Host-lifetime contribution keeping AccountsRuntime live and wiring HttpRelay, RelayedIdentities, and forward-auth.
  contribute(host, accountsPlugin.id("relay-and-mirror"), (self) => {
    const config = self.get(AccountsConfig, {});
    const reported = self.get(ReportedAccess, {});
    const runtime = self.get(AccountsRuntime, {});

    const relay: HttpRelay = {
      name: ACCOUNTS_RELAY_NAME,
      verify: (request) => {
        const settings = config.settings.value;
        return verifyRelayedRequest(
          request.headers,
          settings.enabled,
          settings.publicUrl,
          cachedProxySecret,
        );
      },
    };

    self.contribute(Http, {
      relays: [relay],
      routes: {
        "GET /_pi-roam/accounts/forward-auth": {
          public: true,
          handler: async (request, ctx): Promise<HttpResponse> => {
            const settings = config.settings.value;
            const accessSecret = await config.secret({ slot: "accessSecret" }, ctx);
            const proxySecret = await config.secret({ slot: "proxySecret" }, ctx);
            const expectedSecret =
              accessSecret.length > 0
                ? accessSecret
                : proxySecret.length > 0
                  ? proxySecret
                  : undefined;

            const decision = evaluateForwardAuth(
              request.headers,
              request.query,
              settings.enabled,
              settings.ownerIdentity,
              reported.snapshot.value,
              expectedSecret,
            );

            if (decision.kind === "unauthorized") {
              return {
                kind: "json",
                status: 401,
                headers: NO_STORE,
                value: { allowed: false, error: "unauthorized", reason: decision.reason },
              };
            }
            if (decision.kind === "deny") {
              return {
                kind: "json",
                status: 403,
                headers: NO_STORE,
                value: { allowed: false, reason: decision.reason },
              };
            }
            return {
              kind: "json",
              status: 200,
              headers: {
                ...NO_STORE,
                "x-pi-accounts-role": decision.role,
                "x-pi-accounts-subject": decision.subject,
              },
              value: { allowed: true, role: decision.role, subject: decision.subject },
            };
          },
        },
      },
    });

    self.contribute(RelayedIdentities, {
      relay: ACCOUNTS_RELAY_NAME,
      route: ACCOUNTS_RELAY_ROUTE,
      leave: "/_pi-roam/sign-in/accounts/logout",
      identityOf: (request): RelayedIdentity | undefined => {
        const settings = config.settings.value;
        if (!settings.enabled) {
          return undefined;
        }
        return extractRelayedIdentity(request.headers, settings.ownerIdentity);
      },
      joined: async (identity, ctx) => {
        if (identity.provider === ACCOUNTS_ADMISSION_PROVIDER) {
          await runtime.waitForAdmissionMirrored({ admission: identity.subject }, ctx);
          return;
        }
        await runtime.waitForUserMirrored({ subject: identity.subject }, ctx);
      },
    });
  });
}

import {
  type Context,
  type Reference,
  reportError,
  sleep,
  until,
  type Writable,
  withAbortSignal,
} from "@earendil-works/pi-roam/v1";
import type {
  People,
  PluginGroupSource,
  PluginRosterScope,
} from "@earendil-works/pi-roam/v1/server";
import type { SignInFlow } from "@earendil-works/pi-roam/v1/server/sign-in";
import type { AccountsConfig } from "./contract.server.ts";
import type { AccountSettings } from "./contract.ts";
import { DirectoryClientError, fetchDirectorySnapshot } from "./idp-client.ts";
import { ACCOUNTS_PROVIDER, accountsPlugin } from "./plugin.ts";

/** Result of a single roster + group sync pass. */
export type RosterPassResult =
  | {
      readonly ok: true;
      readonly skipped?: true;
      readonly syncedUsers: number;
      readonly syncedGroups: number;
      readonly revokedDisabled: number;
    }
  | {
      readonly ok: false;
      readonly reason: string;
    };

export interface RosterSyncDeps {
  readonly config: Reference<typeof AccountsConfig>;
  readonly flow: Reference<typeof SignInFlow>;
  readonly people: Reference<typeof People>;
  readonly groupSource: Writable<PluginGroupSource | null>;
}

const BACKOFF_STEPS_MS = [5_000, 15_000, 30_000, 60_000] as const;

/** Builds the `PluginRosterScope` key for external directory sync. */
export function rosterScopeFor(scope: string): PluginRosterScope {
  return {
    plugin: accountsPlugin.name,
    provider: ACCOUNTS_PROVIDER,
    scope: scope.trim() || "default",
  };
}

/**
 * Executes a single idempotent directory user + group sync pass.
 * Fails closed (`groupSource.set(null)`) whenever disabled, unconfigured, or on any error.
 */
export async function runRosterSyncPass(
  settings: AccountSettings,
  deps: RosterSyncDeps,
  ctx: Context,
): Promise<RosterPassResult> {
  if (!settings.enabled || settings.directoryUrl.length === 0) {
    deps.groupSource.set(null);
    return { ok: true, skipped: true, syncedUsers: 0, syncedGroups: 0, revokedDisabled: 0 };
  }

  const source = rosterScopeFor(settings.directoryScope);
  let stage: "token" | "fetch" | "revoke" | "people" | "groups" = "token";
  try {
    const rawToken = await deps.config.secret({ slot: "directoryToken" }, ctx);
    const bearer = rawToken.length > 0 ? rawToken : undefined;
    stage = "fetch";
    const snapshot = await fetchDirectorySnapshot(
      settings.directoryUrl,
      bearer,
      settings.ownerIdentity,
      ctx,
    );
    ctx.abortSignal?.throwIfAborted();

    stage = "revoke";
    for (const subject of snapshot.disabledSubjects) {
      await deps.flow.revokeIdentity({ provider: ACCOUNTS_PROVIDER, subject }, ctx);
    }

    stage = "people";
    const exclude = settings.ownerIdentity.trim();
    await deps.flow.syncPeople(
      {
        source,
        ...(exclude.length > 0 ? { exclude } : {}),
        members: snapshot.activeMembers.map((m) => ({ subject: m.subject, name: m.name })),
      },
      ctx,
    );
    ctx.abortSignal?.throwIfAborted();

    stage = "groups";
    if (deps.groupSource.value === null) {
      deps.groupSource.set({ kind: "connected", source });
    }
    await deps.people.syncPluginGroups(
      {
        source,
        groups: snapshot.groups.map((g) => ({
          subject: g.subject,
          name: g.name,
          members: [...g.members],
        })),
      },
      ctx,
    );
    ctx.abortSignal?.throwIfAborted();

    if (
      deps.groupSource.value?.kind !== "verified" ||
      deps.groupSource.value.source.scope !== source.scope
    ) {
      deps.groupSource.set({ kind: "verified", source });
    }

    return {
      ok: true,
      syncedUsers: snapshot.activeMembers.length,
      syncedGroups: snapshot.groups.length,
      revokedDisabled: snapshot.disabledSubjects.length,
    };
  } catch (error) {
    if (ctx.abortSignal?.aborted) {
      return { ok: false, reason: "Sync aborted" };
    }
    // Fail closed: immediately suspend external group access on failure or disconnect.
    deps.groupSource.set(null);
    const reason =
      error instanceof DirectoryClientError ? error.message : `Directory sync failed at ${stage}`;
    return { ok: false, reason };
  }
}

/** Computes a fingerprint of the settings fields that require restarting the background sync loop. */
export function rosterSettingsKey(settings: AccountSettings): string {
  return JSON.stringify([
    settings.enabled,
    settings.directoryUrl,
    settings.directoryScope,
    settings.ownerIdentity,
    settings.syncIntervalSeconds,
    settings.hasDirectoryToken,
  ]);
}

/**
 * Runs the resilient background roster sync loop until `ctx.abortSignal` aborts.
 * Reacts immediately to configuration changes via `until(...)` and supports manual wake signals.
 */
export async function runRosterSyncLoop(
  deps: RosterSyncDeps,
  wakeTick: Writable<number>,
  onPass: (result: RosterPassResult) => void,
  ctx: Context,
): Promise<void> {
  let currentKey = rosterSettingsKey(deps.config.settings.value);

  for (;;) {
    if (ctx.abortSignal?.aborted) {
      return;
    }
    const settings = deps.config.settings.value;
    const stop = new AbortController();
    const passCtx = withAbortSignal(stop.signal, ctx);

    const loopPromise =
      settings.enabled && settings.directoryUrl.length > 0
        ? syncWhileEnabled(settings, deps, wakeTick, onPass, passCtx)
        : Promise.resolve().then(() => {
            deps.groupSource.set(null);
            onPass({
              ok: true,
              skipped: true,
              syncedUsers: 0,
              syncedGroups: 0,
              revokedDisabled: 0,
            });
          });

    try {
      const nextSettings = await until(
        deps.config.settings,
        (value) => rosterSettingsKey(value) !== currentKey,
        ctx,
      );
      currentKey = rosterSettingsKey(nextSettings);
    } catch {
      return;
    } finally {
      stop.abort();
      if (!ctx.abortSignal?.aborted) {
        deps.groupSource.set(null);
      }
      await loopPromise.catch(() => undefined);
    }
  }
}

async function syncWhileEnabled(
  settings: AccountSettings,
  deps: RosterSyncDeps,
  wakeTick: Writable<number>,
  onPass: (result: RosterPassResult) => void,
  ctx: Context,
): Promise<void> {
  let failures = 0;

  while (!ctx.abortSignal?.aborted) {
    const startedWake = wakeTick.value;
    const result = await runRosterSyncPass(settings, deps, ctx);
    if (ctx.abortSignal?.aborted) {
      return;
    }
    onPass(result);

    let delayMs: number;
    if (result.ok) {
      failures = 0;
      delayMs = settings.syncIntervalSeconds * 1000;
    } else {
      failures += 1;
      if (failures === 2) {
        reportError("igouss.accounts: directory sync failing", result.reason, ctx);
      }
      delayMs = BACKOFF_STEPS_MS[Math.min(failures - 1, BACKOFF_STEPS_MS.length - 1)] ?? 60_000;
    }

    const wakeController = new AbortController();
    const waitCtx = withAbortSignal(wakeController.signal, ctx);
    try {
      await Promise.race([
        sleep(delayMs, waitCtx),
        until(wakeTick, (tick) => tick !== startedWake, waitCtx),
      ]);
    } catch {
      return;
    } finally {
      wakeController.abort();
    }
  }
}

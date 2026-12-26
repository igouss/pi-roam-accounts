import { arr, bool, type Ctx, method, nul, obj, str, ThingId } from "@earendil-works/pi-roam/v1";
import {
  AccountSettings,
  ConnectionHealth,
  ConnectionTestResult,
  IdentityAuditRow,
  RevokeResult,
  SettingsChange,
  SyncNowResult,
} from "./contract.ts";
import { accountsPlugin } from "./plugin.ts";

/** Complete idempotent access snapshot mirrored to the external gateway (Rule 1). */
export const AccessSnapshot = obj({
  users: arr(str()),
  admissions: arr(str()),
});
export type AccessSnapshot = {
  readonly users: readonly string[];
  readonly admissions: readonly string[];
};

/** Non-secret policy fields declaratively configurable in `pi.json` under `kinds["igouss.accounts.connection"]`. */
export type PolicyAccountFields = {
  readonly enabled?: boolean;
  readonly publicUrl?: string;
  readonly ownerIdentity?: string;
  readonly autoProvision?: "person" | "none";
  readonly directoryUrl?: string;
  readonly directoryScope?: string;
  readonly accessMirrorUrl?: string;
  readonly syncIntervalSeconds?: number;
};

/** Effective runtime configuration resolved from stored config, `pi.json` policy, and environment variables. */
export interface RuntimeAccountConfig {
  readonly enabled: boolean;
  readonly publicUrl: string;
  readonly publicHost: string;
  readonly ownerIdentity: string;
  readonly autoProvision: "person" | "none";
  readonly directoryUrl: string;
  readonly directoryScope: string;
  readonly accessMirrorUrl: string;
  readonly syncIntervalSeconds: number;
  readonly hasDirectoryToken: boolean;
  readonly hasAccessSecret: boolean;
  readonly hasProxySecret: boolean;
}

/** Secret slot names managed exclusively through Pi Roam's Secrets vault. */
export type SecretSlot = "directoryToken" | "accessSecret" | "proxySecret";

/** Server-local configuration and vault-backed secret store for `igouss.accounts`. */
export const AccountsConfig = accountsPlugin.local("config", {
  version: 1,
  params: {},
  members: {
    settings: AccountSettings,
    configure: method(obj({ thing: ThingId, settings: SettingsChange }), nul()),
    applyPolicy: method(
      obj({
        enabled: bool(),
        publicUrl: str({ max: 512 }),
        ownerIdentity: str({ max: 256 }),
        autoProvision: str(),
        directoryUrl: str({ max: 512 }),
        directoryScope: str({ min: 1, max: 128 }),
        accessMirrorUrl: str({ max: 512 }),
        syncIntervalSeconds: str(),
      }),
      nul(),
    ),
    secret: method(obj({ slot: str() }), str()),
  },
});

/** Server-local access snapshot computation (`RolePersons` + live guest admissions). */
export const ReportedAccess = accountsPlugin.local("reported-access", {
  version: 1,
  params: {},
  members: {
    snapshot: AccessSnapshot,
  },
});

/** Server-local orchestrator for roster sync, access mirroring, and identity audit/revocation. */
export const AccountsRuntime = accountsPlugin.local("runtime", {
  version: 1,
  params: {},
  members: {
    health: ConnectionHealth,
    identities: arr(IdentityAuditRow),
    testConnection: method(obj({}), ConnectionTestResult),
    syncNow: method(obj({}), SyncNowResult),
    revokeSubject: method(obj({ provider: str(), subject: str() }), RevokeResult),
    listIdentities: method(obj({}), arr(IdentityAuditRow)),
    mirrorNow: method(obj({}), nul()),
    waitForUserMirrored: method(obj({ subject: str() }), bool()),
    waitForAdmissionMirrored: method(obj({ admission: str() }), bool()),
  },
});

/** Internal secret reader callback type used by server subsystems. */
export type SecretReader = (slot: SecretSlot, ctx: Ctx) => Promise<string | undefined>;

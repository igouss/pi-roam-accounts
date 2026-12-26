import {
  admin,
  arr,
  bool,
  type IdOf,
  int,
  lit,
  method,
  nul,
  obj,
  oneOf,
  opt,
  PersonId,
  type Static,
  str,
  union,
} from "@earendil-works/pi-roam/v1";
import { messages } from "./messages.ts";
import { accountsPlugin } from "./plugin.ts";

/** Policy deciding whether first verified logins without a roster record create a Pi Person. */
export const AutoProvisionPolicy = oneOf("person", "none");
export type AutoProvisionPolicy = Static<typeof AutoProvisionPolicy>;

/** Overall connection health state shown in Global Settings and Code Mode status. */
export const ConnectionStatus = oneOf("disabled", "idle", "healthy", "degraded", "error");
export type ConnectionStatus = Static<typeof ConnectionStatus>;

/** Non-secret persisted and effective configuration for `igouss.accounts`. */
export const AccountSettings = obj({
  enabled: bool(),
  publicUrl: str({ max: 512 }),
  ownerIdentity: str({ max: 256 }),
  autoProvision: AutoProvisionPolicy,
  directoryUrl: str({ max: 512 }),
  directoryScope: str({ min: 1, max: 128 }),
  accessMirrorUrl: str({ max: 512 }),
  syncIntervalSeconds: int({ min: 15, max: 86_400 }),
  hasDirectoryToken: bool(),
  hasAccessSecret: bool(),
  hasProxySecret: bool(),
});
export type AccountSettings = Static<typeof AccountSettings>;

/** Secret update action submitted via `configure`: keep existing, set new value, or clear. */
export const SecretUpdate = union([
  obj({ kind: lit("keep") }),
  obj({ kind: lit("clear") }),
  obj({ kind: lit("set"), value: str({ min: 1, max: 4096 }) }),
]);
export type SecretUpdate = Static<typeof SecretUpdate>;

/** Configuration change payload accepted by `configure` (owner-only). */
export const SettingsChange = obj({
  enabled: bool(),
  publicUrl: str({ max: 512 }),
  ownerIdentity: str({ max: 256 }),
  autoProvision: AutoProvisionPolicy,
  directoryUrl: str({ max: 512 }),
  directoryScope: str({ min: 1, max: 128 }),
  accessMirrorUrl: str({ max: 512 }),
  syncIntervalSeconds: int({ min: 15, max: 86_400 }),
  directoryToken: opt(SecretUpdate),
  accessSecret: opt(SecretUpdate),
  proxySecret: opt(SecretUpdate),
});
export type SettingsChange = Static<typeof SettingsChange>;

/** Live sync and access-mirroring telemetry exposed in Global Settings. */
export const ConnectionHealth = obj({
  status: ConnectionStatus,
  lastSyncAt: union([int({ min: 0 }), nul()]),
  syncedUsers: int({ min: 0 }),
  syncedGroups: int({ min: 0 }),
  mirroredUsers: int({ min: 0 }),
  mirroredAdmissions: int({ min: 0 }),
  lastMirrorAt: union([int({ min: 0 }), nul()]),
  lastError: union([str({ max: 1024 }), nul()]),
});
export type ConnectionHealth = Static<typeof ConnectionHealth>;

/** Audit entry for a linked external identity (never includes tokens or secret hashes). */
export const IdentityAuditRow = obj({
  provider: str(),
  subject: str(),
  person: PersonId,
  personName: str(),
  activeSignIns: int({ min: 0 }),
  hasRole: bool(),
});
export type IdentityAuditRow = Static<typeof IdentityAuditRow>;

/** Result of `testConnection`. */
export const ConnectionTestResult = obj({
  ok: bool(),
  directoryOk: bool(),
  usersCount: int({ min: 0 }),
  groupsCount: int({ min: 0 }),
  error: union([str({ max: 1024 }), nul()]),
});
export type ConnectionTestResult = Static<typeof ConnectionTestResult>;

/** Result of `syncNow`. */
export const SyncNowResult = obj({
  ok: bool(),
  syncedUsers: int({ min: 0 }),
  syncedGroups: int({ min: 0 }),
  mirroredUsers: int({ min: 0 }),
  mirroredAdmissions: int({ min: 0 }),
  error: union([str({ max: 1024 }), nul()]),
});
export type SyncNowResult = Static<typeof SyncNowResult>;

/** Result of `revokeSubject`. */
export const RevokeResult = obj({
  revoked: bool(),
  provider: str(),
  subject: str(),
});
export type RevokeResult = Static<typeof RevokeResult>;

/** Default configuration used when neither database settings nor environment variables are set. */
export const DEFAULT_ACCOUNT_SETTINGS: AccountSettings = {
  enabled: true,
  publicUrl: "",
  ownerIdentity: "",
  autoProvision: "person",
  directoryUrl: "",
  directoryScope: "default",
  accessMirrorUrl: "",
  syncIntervalSeconds: 300,
  hasDirectoryToken: false,
  hasAccessSecret: false,
  hasProxySecret: false,
};

/** Default health state before any sync or mirror pass runs. */
export const DEFAULT_CONNECTION_HEALTH: ConnectionHealth = {
  status: "idle",
  lastSyncAt: null,
  syncedUsers: 0,
  syncedGroups: 0,
  mirroredUsers: 0,
  mirroredAdmissions: 0,
  lastMirrorAt: null,
  lastError: null,
};

/**
 * Global singleton Thing holding `igouss.accounts` configuration, sync health, and identity audit view.
 * Seeded once in Global; editable by owner (and readable by Admins via `manage`).
 */
export const AccountConnection = accountsPlugin.thing("connection", {
  version: 1,
  seed: { name: "Accounts", input: {} },
  input: obj({}),
  state: {
    settings: AccountSettings,
    health: ConnectionHealth,
    identities: arr(IdentityAuditRow),
  },
  methods: {
    configure: method(obj({ settings: SettingsChange }), nul()),
    testConnection: method(obj({}), ConnectionTestResult),
    syncNow: method(obj({}), SyncNowResult),
    revokeSubject: method(
      obj({
        provider: opt(str({ min: 1, max: 200 })),
        subject: str({ min: 1, max: 256 }),
      }),
      RevokeResult,
    ),
    listIdentities: method(obj({}), arr(IdentityAuditRow)),
  },
  ticks: {
    manage: {
      label: messages.message("tickManage"),
      for: "people",
      gives: [
        "settings",
        "health",
        "identities",
        "configure",
        "testConnection",
        "syncNow",
        "revokeSubject",
        "listIdentities",
      ],
      atLeast: admin,
    },
    adminTools: {
      label: messages.message("tickAdminTools"),
      for: "agents",
      gives: ["settings", "health", "identities", "syncNow", "revokeSubject", "listIdentities"],
      atLeast: admin,
    },
  },
});

export type AccountConnectionId = IdOf<typeof AccountConnection>;
export const AccountConnectionId = str<AccountConnectionId>({ min: 1, max: 200 });

import {
  bool,
  type FacetHost,
  int,
  invalid,
  nul,
  obj,
  type PiRoamPrincipal,
  str,
  union,
} from "@earendil-works/pi-roam/v1";
import { VaultTokenRef } from "@igouss/pi-roam-kit/contract";
import {
  applySecretUpdate,
  parseEnvBool,
  parseEnvIntRange,
  readEnvSecret as readKitEnvSecret,
  readVaultSecret,
} from "@igouss/pi-roam-kit/server/config";
import { normalizeEndpointUrl, normalizePublicUrl } from "./auth.ts";
import { AccountsConfig, type SecretSlot } from "./contract.server.ts";
import {
  type AccountSettings,
  AutoProvisionPolicy,
  DEFAULT_ACCOUNT_SETTINGS,
  type SettingsChange,
} from "./contract.ts";
import { messages } from "./messages.ts";
import { accountsPlugin } from "./plugin.ts";

const StoredConfigData = obj({
  configured: bool(),
  enabled: bool(),
  publicUrl: str(),
  ownerIdentity: str(),
  autoProvision: AutoProvisionPolicy,
  directoryUrl: str(),
  directoryScope: str(),
  accessMirrorUrl: str(),
  syncIntervalSeconds: int(),
  directoryTokenRef: union([VaultTokenRef, nul()]),
  accessSecretRef: union([VaultTokenRef, nul()]),
  proxySecretRef: union([VaultTokenRef, nul()]),
});

/** Persistent singleton document holding non-secret config and opaque Pi Secrets vault references. */
const StoredConfigDoc = accountsPlugin.document("config", {
  schema: StoredConfigData,
  version: 1,
  persist: true,
  checkpointWhen: () => true,
  initial: () => ({
    configured: false,
    enabled: DEFAULT_ACCOUNT_SETTINGS.enabled,
    publicUrl: DEFAULT_ACCOUNT_SETTINGS.publicUrl,
    ownerIdentity: DEFAULT_ACCOUNT_SETTINGS.ownerIdentity,
    autoProvision: DEFAULT_ACCOUNT_SETTINGS.autoProvision,
    directoryUrl: DEFAULT_ACCOUNT_SETTINGS.directoryUrl,
    directoryScope: DEFAULT_ACCOUNT_SETTINGS.directoryScope,
    accessMirrorUrl: DEFAULT_ACCOUNT_SETTINGS.accessMirrorUrl,
    syncIntervalSeconds: DEFAULT_ACCOUNT_SETTINGS.syncIntervalSeconds,
    directoryTokenRef: null,
    accessSecretRef: null,
    proxySecretRef: null,
  }),
});

const SECRET_ENV_VARS: Readonly<Record<SecretSlot, string>> = {
  directoryToken: "PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN",
  accessSecret: "PI_ROAM_ACCOUNTS_ACCESS_SECRET",
  proxySecret: "PI_ROAM_ACCOUNTS_PROXY_SECRET",
};

const SECRET_FILE_ENV_VARS: Readonly<Record<SecretSlot, string>> = {
  directoryToken: "PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN_FILE",
  accessSecret: "PI_ROAM_ACCOUNTS_ACCESS_SECRET_FILE",
  proxySecret: "PI_ROAM_ACCOUNTS_PROXY_SECRET_FILE",
};

/** Reads declarative environment-variable defaults (used when no stored config overrides them). */
export function envAccountDefaults(): Omit<
  AccountSettings,
  "hasDirectoryToken" | "hasAccessSecret" | "hasProxySecret"
> {
  const autoRaw = process.env.PI_ROAM_ACCOUNTS_AUTO_PROVISION?.trim().toLowerCase();
  return {
    enabled: parseEnvBool("PI_ROAM_ACCOUNTS_ENABLED", DEFAULT_ACCOUNT_SETTINGS.enabled),
    publicUrl: normalizePublicUrl(process.env.PI_ROAM_PUBLIC_URL ?? "") ?? "",
    ownerIdentity: (process.env.PI_ROAM_ACCOUNTS_OWNER ?? "").trim(),
    autoProvision: autoRaw === "none" ? "none" : DEFAULT_ACCOUNT_SETTINGS.autoProvision,
    directoryUrl: normalizeEndpointUrl(process.env.PI_ROAM_ACCOUNTS_DIRECTORY_URL ?? "") ?? "",
    directoryScope:
      (process.env.PI_ROAM_ACCOUNTS_DIRECTORY_SCOPE ?? "").trim() ||
      DEFAULT_ACCOUNT_SETTINGS.directoryScope,
    accessMirrorUrl:
      normalizeEndpointUrl(process.env.PI_ROAM_ACCOUNTS_ACCESS_MIRROR_URL ?? "") ?? "",
    syncIntervalSeconds: parseEnvIntRange(
      "PI_ROAM_ACCOUNTS_SYNC_INTERVAL_SEC",
      15,
      86_400,
      DEFAULT_ACCOUNT_SETTINGS.syncIntervalSeconds,
    ),
  };
}

/** Validates and normalizes a `SettingsChange` payload before persisting. */
export function validateSettingsChange(input: SettingsChange): {
  readonly enabled: boolean;
  readonly publicUrl: string;
  readonly ownerIdentity: string;
  readonly autoProvision: "person" | "none";
  readonly directoryUrl: string;
  readonly directoryScope: string;
  readonly accessMirrorUrl: string;
  readonly syncIntervalSeconds: number;
} {
  const publicUrl = normalizePublicUrl(input.publicUrl);
  if (publicUrl === null) {
    throw invalid("args", `accounts: invalid publicUrl ${input.publicUrl}`, {
      message: messages.message("invalidPublicUrl", input.publicUrl),
    });
  }
  const directoryUrl = normalizeEndpointUrl(input.directoryUrl);
  if (directoryUrl === null) {
    throw invalid("args", `accounts: invalid directoryUrl ${input.directoryUrl}`, {
      message: messages.message("invalidDirectoryUrl", input.directoryUrl),
    });
  }
  const accessMirrorUrl = normalizeEndpointUrl(input.accessMirrorUrl);
  if (accessMirrorUrl === null) {
    throw invalid("args", `accounts: invalid accessMirrorUrl ${input.accessMirrorUrl}`, {
      message: messages.message("invalidAccessMirrorUrl", input.accessMirrorUrl),
    });
  }
  if (
    !Number.isInteger(input.syncIntervalSeconds) ||
    input.syncIntervalSeconds < 15 ||
    input.syncIntervalSeconds > 86_400
  ) {
    throw invalid("args", "accounts: invalid syncIntervalSeconds", {
      message: messages.message("invalidSyncInterval"),
    });
  }
  const directoryScope = input.directoryScope.trim() || "default";
  const ownerIdentity = input.ownerIdentity.trim();

  return {
    enabled: input.enabled,
    publicUrl,
    ownerIdentity,
    autoProvision: input.autoProvision,
    directoryUrl,
    directoryScope,
    accessMirrorUrl,
    syncIntervalSeconds: input.syncIntervalSeconds,
  };
}

/** Reads a declarative secret from its `*_FILE` path (preferred) or inline environment variable. */
export function readEnvSecret(slot: SecretSlot): string | undefined {
  return readKitEnvSecret({
    fileVar: SECRET_FILE_ENV_VARS[slot],
    inlineVar: SECRET_ENV_VARS[slot],
  });
}

function isSecretSlot(value: string): value is SecretSlot {
  return value === "directoryToken" || value === "accessSecret" || value === "proxySecret";
}

function refKeyFor(slot: SecretSlot): "directoryTokenRef" | "accessSecretRef" | "proxySecretRef" {
  switch (slot) {
    case "directoryToken":
      return "directoryTokenRef";
    case "accessSecret":
      return "accessSecretRef";
    case "proxySecret":
      return "proxySecretRef";
  }
}

/** Serves `AccountsConfig` on `host`, managing non-secret settings and Pi Secrets vault tokens. */
export function serveAccountsConfig(host: FacetHost<PiRoamPrincipal>): void {
  host.serve(AccountsConfig, (_params, self) => {
    const doc = self.document(StoredConfigDoc);
    const settings = self.derive([doc], ([stored]): AccountSettings => {
      const base = stored.configured
        ? {
            enabled: stored.enabled,
            publicUrl: stored.publicUrl,
            ownerIdentity: stored.ownerIdentity,
            autoProvision: stored.autoProvision,
            directoryUrl: stored.directoryUrl,
            directoryScope: stored.directoryScope,
            accessMirrorUrl: stored.accessMirrorUrl,
            syncIntervalSeconds: stored.syncIntervalSeconds,
          }
        : envAccountDefaults();

      return {
        ...base,
        hasDirectoryToken:
          stored.directoryTokenRef !== null || readEnvSecret("directoryToken") !== undefined,
        hasAccessSecret:
          stored.accessSecretRef !== null || readEnvSecret("accessSecret") !== undefined,
        hasProxySecret:
          stored.proxySecretRef !== null || readEnvSecret("proxySecret") !== undefined,
      };
    });

    return {
      settings,
      configure: async ({ thing, settings: change }, ctx) => {
        const clean = validateSettingsChange(change);
        const dirRef = await applySecretUpdate(
          thing,
          doc.value.directoryTokenRef,
          change.directoryToken,
          ctx,
        );
        const accRef = await applySecretUpdate(
          thing,
          doc.value.accessSecretRef,
          change.accessSecret,
          ctx,
        );
        const prxRef = await applySecretUpdate(
          thing,
          doc.value.proxySecretRef,
          change.proxySecret,
          ctx,
        );

        await doc.change((draft) => {
          draft.configured = true;
          draft.enabled = clean.enabled;
          draft.publicUrl = clean.publicUrl;
          draft.ownerIdentity = clean.ownerIdentity;
          draft.autoProvision = clean.autoProvision;
          draft.directoryUrl = clean.directoryUrl;
          draft.directoryScope = clean.directoryScope;
          draft.accessMirrorUrl = clean.accessMirrorUrl;
          draft.syncIntervalSeconds = clean.syncIntervalSeconds;
          if (dirRef !== undefined) {
            draft.directoryTokenRef = dirRef;
          }
          if (accRef !== undefined) {
            draft.accessSecretRef = accRef;
          }
          if (prxRef !== undefined) {
            draft.proxySecretRef = prxRef;
          }
        }, ctx);
        return null;
      },
      applyPolicy: async (policy, ctx) => {
        const autoProvision = policy.autoProvision === "none" ? "none" : "person";
        const parsedInterval = Number.parseInt(policy.syncIntervalSeconds, 10);
        const clean = validateSettingsChange({
          enabled: policy.enabled,
          publicUrl: policy.publicUrl,
          ownerIdentity: policy.ownerIdentity,
          autoProvision,
          directoryUrl: policy.directoryUrl,
          directoryScope: policy.directoryScope,
          accessMirrorUrl: policy.accessMirrorUrl,
          syncIntervalSeconds: Number.isFinite(parsedInterval)
            ? parsedInterval
            : DEFAULT_ACCOUNT_SETTINGS.syncIntervalSeconds,
        });
        await doc.change((draft) => {
          draft.configured = true;
          draft.enabled = clean.enabled;
          draft.publicUrl = clean.publicUrl;
          draft.ownerIdentity = clean.ownerIdentity;
          draft.autoProvision = clean.autoProvision;
          draft.directoryUrl = clean.directoryUrl;
          draft.directoryScope = clean.directoryScope;
          draft.accessMirrorUrl = clean.accessMirrorUrl;
          draft.syncIntervalSeconds = clean.syncIntervalSeconds;
        }, ctx);
        return null;
      },
      secret: async ({ slot }, ctx) => {
        if (!isSecretSlot(slot)) {
          return "";
        }
        const tokenRef = doc.value[refKeyFor(slot)];
        if (tokenRef !== null) {
          return await readVaultSecret(tokenRef, ctx);
        }
        return readEnvSecret(slot) ?? "";
      },
    };
  });
}

import { Button, Field, Input, Notice, Stack, Switch, Text } from "@earendil-works/elanor-react";
import {
  type Access,
  ErrorLine,
  RowHeading,
  RowList,
  RowNote,
  type ThingSettingsProps,
  useAction,
  useMe,
  useMessages,
  ValueRow,
} from "@earendil-works/pi-roam/v1/web";
import { useState } from "react";
import type {
  AccountConnection,
  AccountSettings,
  AutoProvisionPolicy,
  ConnectionHealth,
  ConnectionStatus,
  ConnectionTestResult,
  IdentityAuditRow,
  SecretUpdate,
  SyncNowResult,
} from "./contract.ts";
import { messages } from "./messages.ts";

export const SETTINGS_READ = ["settings", "health", "identities"] as const;

type Managed = Access<typeof AccountConnection.contract, "manage">;

interface ConfigDraft {
  readonly enabled: boolean;
  readonly publicUrl: string;
  readonly ownerIdentity: string;
  readonly autoProvision: AutoProvisionPolicy;
  readonly directoryUrl: string;
  readonly directoryScope: string;
  readonly accessMirrorUrl: string;
  readonly syncIntervalSeconds: string;
  readonly directoryTokenInput: string;
  readonly clearDirectoryToken: boolean;
  readonly accessSecretInput: string;
  readonly clearAccessSecret: boolean;
  readonly proxySecretInput: string;
  readonly clearProxySecret: boolean;
}

function draftFromSettings(settings: AccountSettings): ConfigDraft {
  return {
    enabled: settings.enabled,
    publicUrl: settings.publicUrl,
    ownerIdentity: settings.ownerIdentity,
    autoProvision: settings.autoProvision,
    directoryUrl: settings.directoryUrl,
    directoryScope: settings.directoryScope,
    accessMirrorUrl: settings.accessMirrorUrl,
    syncIntervalSeconds: String(settings.syncIntervalSeconds),
    directoryTokenInput: "",
    clearDirectoryToken: false,
    accessSecretInput: "",
    clearAccessSecret: false,
    proxySecretInput: "",
    clearProxySecret: false,
  };
}

function secretUpdateOf(input: string, clear: boolean): SecretUpdate {
  if (clear) {
    return { kind: "clear" };
  }
  const trimmed = input.trim();
  if (trimmed.length > 0) {
    return { kind: "set", value: trimmed };
  }
  return { kind: "keep" };
}

function formatEpoch(epochMs: number | null, neverLabel: string): string {
  if (epochMs === null) {
    return neverLabel;
  }
  return new Date(epochMs).toLocaleString();
}

function statusMessageKey(
  status: ConnectionStatus,
): "statusDisabled" | "statusIdle" | "statusHealthy" | "statusDegraded" | "statusError" {
  switch (status) {
    case "disabled":
      return "statusDisabled";
    case "idle":
      return "statusIdle";
    case "healthy":
      return "statusHealthy";
    case "degraded":
      return "statusDegraded";
    case "error":
      return "statusError";
  }
}

/** Global Settings UI for `igouss.accounts` (`AccountConnection`). */
export function AccountConnectionSettings({
  held,
  readOnly,
}: ThingSettingsProps<typeof AccountConnection, typeof SETTINGS_READ>) {
  const { t } = useMessages(messages);
  const me = useMe();
  const manage = held.can.manage;
  const { settings, health, identities } = held.data;
  const isOwner = !readOnly && me?.kind === "person" && me.owner;

  if (manage === undefined) {
    return null;
  }

  return (
    <Stack align="stretch" data-accounts-settings={health.status} gap="small">
      <StatusSection health={health} />
      <ActionsSection isOwner={isOwner} manage={manage} owner={held} readOnly={readOnly} />
      <ConfigurationSection isOwner={isOwner} manage={manage} owner={held} settings={settings} />
      {isOwner || readOnly ? null : (
        <RowNote data={{ "data-accounts-owner-only": "" }}>{t("ownerOnly")}</RowNote>
      )}
      <IdentitiesSection identities={identities} manage={manage} owner={held} readOnly={readOnly} />
    </Stack>
  );
}

function StatusSection({ health }: { readonly health: ConnectionHealth }) {
  const { t } = useMessages(messages);
  const never = t("never");

  return (
    <>
      <RowHeading>{t("statusHeading")}</RowHeading>
      {health.lastError === null ? null : (
        <Notice.Root data-accounts-error="" live={false} semantic="warning">
          <Notice.Icon />
          <Notice.Title>{health.lastError}</Notice.Title>
        </Notice.Root>
      )}
      <RowList>
        <ValueRow
          label={t("statusHeading")}
          value={<span data-accounts-status="">{t(statusMessageKey(health.status))}</span>}
        />
        <ValueRow
          label={t("lastSyncLabel")}
          value={
            <span data-accounts-sync-summary="">
              {formatEpoch(health.lastSyncAt, never)} ·{" "}
              {t("syncedCounts", health.syncedUsers, health.syncedGroups)}
            </span>
          }
        />
        <ValueRow
          label={t("lastMirrorLabel")}
          value={
            <span data-accounts-mirror-summary="">
              {formatEpoch(health.lastMirrorAt, never)} ·{" "}
              {t("mirroredCounts", health.mirroredUsers, health.mirroredAdmissions)}
            </span>
          }
        />
      </RowList>
    </>
  );
}

function ActionsSection({
  isOwner,
  manage,
  owner,
  readOnly,
}: {
  readonly isOwner: boolean;
  readonly manage: Managed;
  readonly owner: Parameters<typeof useAction>[0];
  readonly readOnly: boolean;
}) {
  const { t } = useMessages(messages);
  const testAction = useAction(owner);
  const syncAction = useAction(owner);
  const [testResult, setTestResult] = useState<ConnectionTestResult>();
  const [syncResult, setSyncResult] = useState<SyncNowResult>();

  if (readOnly) {
    return null;
  }

  return (
    <>
      <RowHeading>{t("actionsHeading")}</RowHeading>
      <Stack align="stretch" gap="xSmall">
        <Stack direction="row" gap="xSmall" wrap="wrap">
          <Button
            data-accounts-sync-now=""
            onClick={() => {
              syncAction
                .run((ctx) => manage.syncNow({}, ctx))
                .then((res) => {
                  if (res.kind === "done") {
                    setSyncResult(res.value);
                  }
                })
                .catch(() => undefined);
            }}
            pending={syncAction.pending}
          >
            {t("syncNowButton")}
          </Button>
          {isOwner ? (
            <Button
              data-accounts-test-connection=""
              onClick={() => {
                testAction
                  .run((ctx) => manage.testConnection({}, ctx))
                  .then((res) => {
                    if (res.kind === "done") {
                      setTestResult(res.value);
                    }
                  })
                  .catch(() => undefined);
              }}
              pending={testAction.pending}
            >
              {t("testConnectionButton")}
            </Button>
          ) : null}
        </Stack>
        <ErrorLine text={syncAction.error ?? testAction.error} />
        {testResult === undefined ? null : (
          <Text data-accounts-test-result="">
            {testResult.ok
              ? t("testConnectionPassed", testResult.usersCount, testResult.groupsCount)
              : (testResult.error ?? "Connection failed.")}
          </Text>
        )}
        {syncResult === undefined ? null : (
          <Text data-accounts-sync-result="">
            {syncResult.ok
              ? t("syncCompleted", syncResult.syncedUsers, syncResult.syncedGroups)
              : (syncResult.error ?? "Sync failed.")}
          </Text>
        )}
      </Stack>
    </>
  );
}

function ConfigurationSection({
  isOwner,
  manage,
  owner,
  settings,
}: {
  readonly isOwner: boolean;
  readonly manage: Managed;
  readonly owner: Parameters<typeof useAction>[0];
  readonly settings: AccountSettings;
}) {
  const { t } = useMessages(messages);
  const saveAction = useAction(owner);
  const [draft, setDraft] = useState<ConfigDraft>();
  const [saved, setSaved] = useState(false);

  const shown = draft ?? draftFromSettings(settings);
  const disabled = !isOwner || saveAction.pending;

  const updateDraft = (patch: Partial<ConfigDraft>) => {
    setSaved(false);
    setDraft({ ...shown, ...patch });
  };

  const parsedInterval = Number.parseInt(shown.syncIntervalSeconds, 10);
  const validInterval =
    Number.isInteger(parsedInterval) && parsedInterval >= 15 && parsedInterval <= 86_400;

  const save = async () => {
    if (!(isOwner && validInterval)) {
      return;
    }
    const result = await saveAction.run((ctx) =>
      manage.configure(
        {
          settings: {
            enabled: shown.enabled,
            publicUrl: shown.publicUrl.trim(),
            ownerIdentity: shown.ownerIdentity.trim(),
            autoProvision: shown.autoProvision,
            directoryUrl: shown.directoryUrl.trim(),
            directoryScope: shown.directoryScope.trim() || "default",
            accessMirrorUrl: shown.accessMirrorUrl.trim(),
            syncIntervalSeconds: parsedInterval,
            directoryToken: secretUpdateOf(shown.directoryTokenInput, shown.clearDirectoryToken),
            accessSecret: secretUpdateOf(shown.accessSecretInput, shown.clearAccessSecret),
            proxySecret: secretUpdateOf(shown.proxySecretInput, shown.clearProxySecret),
          },
        },
        ctx,
      ),
    );
    if (result.kind === "done") {
      setDraft(undefined);
      setSaved(true);
    }
  };

  return (
    <>
      <RowHeading>{t("configHeading")}</RowHeading>
      <Stack align="stretch" gap="xSmall">
        <Stack align="center" direction="row" gap="xSmall">
          <Switch.Root
            aria-label={t("enabledLabel")}
            checked={shown.enabled}
            disabled={disabled}
            onCheckedChange={(checked) => updateDraft({ enabled: checked })}
          >
            <Switch.Thumb />
          </Switch.Root>
          <Text>{t("enabledLabel")}</Text>
        </Stack>

        <Field.Root>
          <Field.Label>{t("publicUrlLabel")}</Field.Label>
          <Input
            disabled={disabled}
            onValueChange={(value) => updateDraft({ publicUrl: value })}
            placeholder="https://pi-roam.example.ts.net"
            value={shown.publicUrl}
          />
        </Field.Root>

        <Field.Root>
          <Field.Label>{t("ownerIdentityLabel")}</Field.Label>
          <Input
            disabled={disabled}
            onValueChange={(value) => updateDraft({ ownerIdentity: value })}
            placeholder="owner@example.com"
            value={shown.ownerIdentity}
          />
        </Field.Root>

        <Field.Root>
          <Field.Label>{t("autoProvisionLabel")}</Field.Label>
          <Stack direction="row" gap="xSmall" wrap="wrap">
            <Button
              disabled={disabled}
              hierarchy={shown.autoProvision === "person" ? "primary" : "secondary"}
              onClick={() => updateDraft({ autoProvision: "person" })}
            >
              {t("autoProvisionPerson")}
            </Button>
            <Button
              disabled={disabled}
              hierarchy={shown.autoProvision === "none" ? "primary" : "secondary"}
              onClick={() => updateDraft({ autoProvision: "none" })}
            >
              {t("autoProvisionNone")}
            </Button>
          </Stack>
        </Field.Root>

        <Field.Root>
          <Field.Label>{t("directoryUrlLabel")}</Field.Label>
          <Input
            disabled={disabled}
            onValueChange={(value) => updateDraft({ directoryUrl: value })}
            placeholder="https://accounts.internal.ts.net"
            value={shown.directoryUrl}
          />
        </Field.Root>

        <Field.Root>
          <Field.Label>{t("directoryScopeLabel")}</Field.Label>
          <Input
            disabled={disabled}
            onValueChange={(value) => updateDraft({ directoryScope: value })}
            placeholder="default"
            value={shown.directoryScope}
          />
        </Field.Root>

        <Field.Root>
          <Field.Label>{t("accessMirrorUrlLabel")}</Field.Label>
          <Input
            disabled={disabled}
            onValueChange={(value) => updateDraft({ accessMirrorUrl: value })}
            placeholder="https://accounts.internal.ts.net/v1/access"
            value={shown.accessMirrorUrl}
          />
        </Field.Root>

        <Field.Root>
          <Field.Label>{t("syncIntervalLabel")}</Field.Label>
          <Input
            disabled={disabled}
            onValueChange={(value) => updateDraft({ syncIntervalSeconds: value })}
            placeholder="300"
            value={shown.syncIntervalSeconds}
          />
        </Field.Root>

        <RowHeading>{t("secretsHeading")}</RowHeading>

        <SecretFieldRow
          cleared={shown.clearDirectoryToken}
          disabled={disabled}
          hasStored={settings.hasDirectoryToken}
          label={t("directoryTokenLabel")}
          onChange={(value) =>
            updateDraft({ directoryTokenInput: value, clearDirectoryToken: false })
          }
          onClear={() => updateDraft({ directoryTokenInput: "", clearDirectoryToken: true })}
          value={shown.directoryTokenInput}
        />

        <SecretFieldRow
          cleared={shown.clearAccessSecret}
          disabled={disabled}
          hasStored={settings.hasAccessSecret}
          label={t("accessSecretLabel")}
          onChange={(value) => updateDraft({ accessSecretInput: value, clearAccessSecret: false })}
          onClear={() => updateDraft({ accessSecretInput: "", clearAccessSecret: true })}
          value={shown.accessSecretInput}
        />

        <SecretFieldRow
          cleared={shown.clearProxySecret}
          disabled={disabled}
          hasStored={settings.hasProxySecret}
          label={t("proxySecretLabel")}
          onChange={(value) => updateDraft({ proxySecretInput: value, clearProxySecret: false })}
          onClear={() => updateDraft({ proxySecretInput: "", clearProxySecret: true })}
          value={shown.proxySecretInput}
        />

        {isOwner ? (
          <Stack align="stretch" gap="xSmall">
            {validInterval ? null : <ErrorLine text={t("invalidSyncInterval")} />}
            <ErrorLine text={saveAction.error} />
            {saved ? <Text data-accounts-saved="">{t("savedNotice")}</Text> : null}
            <Stack align="end">
              <Button
                data-accounts-save=""
                disabled={draft === undefined || !validInterval}
                hierarchy="primary"
                onClick={() => {
                  save().catch(() => undefined);
                }}
                pending={saveAction.pending}
              >
                {t("saveButton")}
              </Button>
            </Stack>
          </Stack>
        ) : null}
      </Stack>
    </>
  );
}

function SecretFieldRow({
  label,
  value,
  hasStored,
  cleared,
  disabled,
  onChange,
  onClear,
}: {
  readonly label: string;
  readonly value: string;
  readonly hasStored: boolean;
  readonly cleared: boolean;
  readonly disabled: boolean;
  readonly onChange: (value: string) => void;
  readonly onClear: () => void;
}) {
  const { t } = useMessages(messages);
  const placeholder = hasStored && !cleared ? t("secretStored") : t("secretNotSet");

  return (
    <Stack align="end" direction="row" gap="xSmall">
      <Field.Root>
        <Field.Label>{label}</Field.Label>
        <Input
          disabled={disabled}
          onValueChange={onChange}
          placeholder={placeholder}
          type="password"
          value={value}
        />
      </Field.Root>
      {hasStored && !cleared ? (
        <Button disabled={disabled} hierarchy="tertiary" onClick={onClear}>
          {t("clearSecret")}
        </Button>
      ) : null}
    </Stack>
  );
}

function IdentitiesSection({
  identities,
  manage,
  owner,
  readOnly,
}: {
  readonly identities: readonly IdentityAuditRow[];
  readonly manage: Managed;
  readonly owner: Parameters<typeof useAction>[0];
  readonly readOnly: boolean;
}) {
  const { t } = useMessages(messages);
  const revokeAction = useAction(owner);
  const [revokedSubject, setRevokedSubject] = useState<string>();

  return (
    <>
      <RowHeading>{t("identitiesHeading")}</RowHeading>
      <Stack align="stretch" gap="xSmall">
        <ErrorLine text={revokeAction.error} />
        {revokedSubject === undefined ? null : (
          <Text data-accounts-revoked="">{t("revokedNotice", revokedSubject)}</Text>
        )}
        {identities.length === 0 ? (
          <Text data-accounts-identities-empty="">{t("identitiesEmpty")}</Text>
        ) : (
          identities.map((row) => (
            <Stack
              align="center"
              data-accounts-identity={row.subject}
              direction="row"
              gap="xSmall"
              key={`${row.provider}:${row.subject}`}
              wrap="wrap"
            >
              <Text>
                {row.subject} ({row.provider}) · {t("signInsCount", row.activeSignIns)} ·{" "}
                {row.hasRole ? t("roleGranted") : t("roleNone")}
              </Text>
              {readOnly ? null : (
                <Button
                  disabled={revokeAction.pending}
                  hierarchy="tertiary"
                  onClick={() => {
                    revokeAction
                      .run((ctx) =>
                        manage.revokeSubject({ provider: row.provider, subject: row.subject }, ctx),
                      )
                      .then((res) => {
                        if (res.kind === "done") {
                          setRevokedSubject(row.subject);
                        }
                      })
                      .catch(() => undefined);
                  }}
                  semantic="negative"
                >
                  {t("revokeButton")}
                </Button>
              )}
            </Stack>
          ))
        )}
      </Stack>
    </>
  );
}

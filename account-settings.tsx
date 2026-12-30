import { Button, Field, Input, Notice, Stack, Text } from "@earendil-works/elanor-react";
import {
  type Access,
  ConfirmSheet,
  ErrorLine,
  RowHeading,
  RowList,
  RowNote,
  type ThingSettingsProps,
  useMessages,
  ValueRow,
} from "@earendil-works/pi-roam/v1/web";
import { formatEpoch, parseIntRange, secretUpdateOf } from "@igouss/pi-roam-kit/form";
import {
  SwitchRow,
  useIsOwner,
  useSafeAction,
  useSettingsDraft,
  VaultSecretField,
} from "@igouss/pi-roam-kit/web";
import { useState } from "react";
import type {
  AccountConnection,
  AccountSettings,
  AutoProvisionPolicy,
  ConnectionHealth,
  ConnectionStatus,
  ConnectionTestResult,
  IdentityAuditRow,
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
  const manage = held.can.manage;
  const { settings, health, identities } = held.data;
  const isOwner = useIsOwner(readOnly);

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
  readonly owner: Parameters<typeof useSafeAction>[0];
  readonly readOnly: boolean;
}) {
  const { t } = useMessages(messages);
  const testAction = useSafeAction(owner);
  const syncAction = useSafeAction(owner);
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
            onClick={() => syncAction.invoke((ctx) => manage.syncNow({}, ctx), setSyncResult)}
            pending={syncAction.pending}
          >
            {t("syncNowButton")}
          </Button>
          {isOwner ? (
            <Button
              data-accounts-test-connection=""
              onClick={() =>
                testAction.invoke((ctx) => manage.testConnection({}, ctx), setTestResult)
              }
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
  readonly owner: Parameters<typeof useSafeAction>[0];
  readonly settings: AccountSettings;
}) {
  const { t } = useMessages(messages);
  const saveAction = useSafeAction(owner);
  const { shown, isDirty, saved, updateDraft, markSaved } = useSettingsDraft(
    settings,
    draftFromSettings,
  );
  const disabled = !isOwner || saveAction.pending;

  const intervalRange = parseIntRange(shown.syncIntervalSeconds, 15, 86_400);

  const save = () => {
    if (!(isOwner && intervalRange.ok)) {
      return;
    }
    saveAction.invoke(
      (ctx) =>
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
              syncIntervalSeconds: intervalRange.value,
              directoryToken: secretUpdateOf(shown.directoryTokenInput, shown.clearDirectoryToken),
              accessSecret: secretUpdateOf(shown.accessSecretInput, shown.clearAccessSecret),
              proxySecret: secretUpdateOf(shown.proxySecretInput, shown.clearProxySecret),
            },
          },
          ctx,
        ),
      () => markSaved(),
    );
  };

  return (
    <>
      <RowHeading>{t("configHeading")}</RowHeading>
      <Stack align="stretch" gap="xSmall">
        <SwitchRow
          checked={shown.enabled}
          disabled={disabled}
          label={t("enabledLabel")}
          onCheckedChange={(checked) => updateDraft({ enabled: checked })}
        />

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

        <VaultSecretField
          cleared={shown.clearDirectoryToken}
          clearLabel={t("clearSecret")}
          disabled={disabled}
          hasStored={settings.hasDirectoryToken}
          label={t("directoryTokenLabel")}
          notSetLabel={t("secretNotSet")}
          onChange={(value) =>
            updateDraft({ directoryTokenInput: value, clearDirectoryToken: false })
          }
          onClear={() => updateDraft({ directoryTokenInput: "", clearDirectoryToken: true })}
          storedLabel={t("secretStored")}
          value={shown.directoryTokenInput}
        />

        <VaultSecretField
          cleared={shown.clearAccessSecret}
          clearLabel={t("clearSecret")}
          disabled={disabled}
          hasStored={settings.hasAccessSecret}
          label={t("accessSecretLabel")}
          notSetLabel={t("secretNotSet")}
          onChange={(value) => updateDraft({ accessSecretInput: value, clearAccessSecret: false })}
          onClear={() => updateDraft({ accessSecretInput: "", clearAccessSecret: true })}
          storedLabel={t("secretStored")}
          value={shown.accessSecretInput}
        />

        <VaultSecretField
          cleared={shown.clearProxySecret}
          clearLabel={t("clearSecret")}
          disabled={disabled}
          hasStored={settings.hasProxySecret}
          label={t("proxySecretLabel")}
          notSetLabel={t("secretNotSet")}
          onChange={(value) => updateDraft({ proxySecretInput: value, clearProxySecret: false })}
          onClear={() => updateDraft({ proxySecretInput: "", clearProxySecret: true })}
          storedLabel={t("secretStored")}
          value={shown.proxySecretInput}
        />

        {isOwner ? (
          <Stack align="stretch" gap="xSmall">
            {intervalRange.ok ? null : <ErrorLine text={t("invalidSyncInterval")} />}
            <ErrorLine text={saveAction.error} />
            {saved ? <Text data-accounts-saved="">{t("savedNotice")}</Text> : null}
            <Stack align="end">
              <Button
                data-accounts-save=""
                disabled={!(isDirty && intervalRange.ok)}
                hierarchy="primary"
                onClick={save}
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

function IdentitiesSection({
  identities,
  manage,
  owner,
  readOnly,
}: {
  readonly identities: readonly IdentityAuditRow[];
  readonly manage: Managed;
  readonly owner: Parameters<typeof useSafeAction>[0];
  readonly readOnly: boolean;
}) {
  const { t } = useMessages(messages);
  const revokeAction = useSafeAction(owner);
  const [revokedSubject, setRevokedSubject] = useState<string>();
  const [confirmRow, setConfirmRow] = useState<IdentityAuditRow>();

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
                  onClick={() => setConfirmRow(row)}
                  semantic="negative"
                >
                  {t("revokeButton")}
                </Button>
              )}
            </Stack>
          ))
        )}
      </Stack>
      {confirmRow === undefined ? null : (
        <ConfirmSheet
          act={t("revokeButton")}
          onClose={() => setConfirmRow(undefined)}
          onConfirm={async (ctx) => {
            await manage.revokeSubject(
              { provider: confirmRow.provider, subject: confirmRow.subject },
              ctx,
            );
            setRevokedSubject(confirmRow.subject);
            setConfirmRow(undefined);
          }}
          text={t("revokeConfirmHint")}
          title={t("revokeConfirmNamed", confirmRow.subject)}
        />
      )}
    </>
  );
}

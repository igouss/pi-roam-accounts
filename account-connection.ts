import {
  bool,
  type Ctx,
  type FacetHost,
  forbidden,
  int,
  type MessageData,
  type PersonId,
  type PiRoamPrincipal,
  str,
} from "@earendil-works/pi-roam/v1";
import {
  type Applied,
  callerKey,
  OwnerAccess,
  thingServer,
} from "@earendil-works/pi-roam/v1/server";
import { AccountsConfig, AccountsRuntime } from "./contract.server.ts";
import { AccountConnection, AutoProvisionPolicy } from "./contract.ts";
import { messages } from "./messages.ts";
import { ACCOUNTS_PROVIDER } from "./plugin.ts";

const WRITTEN: Applied = { kind: "written" };

const POLICY_FIELDS = {
  enabled: bool(),
  publicUrl: str({ max: 512 }),
  ownerIdentity: str({ max: 256 }),
  autoProvision: AutoProvisionPolicy,
  directoryUrl: str({ max: 512 }),
  directoryScope: str({ min: 1, max: 128 }),
  accessMirrorUrl: str({ max: 512 }),
  syncIntervalSeconds: int({ min: 15, max: 86_400 }),
};

type PolicyFieldName = keyof typeof POLICY_FIELDS;
const POLICY_FIELD_NAMES: readonly PolicyFieldName[] = [
  "enabled",
  "publicUrl",
  "ownerIdentity",
  "autoProvision",
  "directoryUrl",
  "directoryScope",
  "accessMirrorUrl",
  "syncIntervalSeconds",
];

async function requireOwner(
  person: PersonId | undefined,
  message: MessageData,
  ctx: Ctx<PiRoamPrincipal>,
): Promise<PersonId> {
  if (person === undefined) {
    throw forbidden("igouss.accounts: only the machine owner may perform this action", { message });
  }
  const access = await ctx.get(OwnerAccess, {
    callerKey: callerKey({ kind: "person", person, name: "" }),
  });
  if (!access.owner.value) {
    throw forbidden("igouss.accounts: only the machine owner may perform this action", { message });
  }
  return person;
}

/**
 * Serves the Global singleton `AccountConnection` Thing with owner-only mutations
 * and declarative `pi.json` policy reconciliation.
 */
export function serveAccountConnection(host: FacetHost<PiRoamPrincipal>): void {
  thingServer(host, AccountConnection, {
    implement: ({ thing, caller, self }) => {
      const config = self.get(AccountsConfig, {});
      const runtime = self.get(AccountsRuntime, {});
      const person = caller.kind === "person" ? caller.person : undefined;

      return {
        settings: () => config.settings,
        health: () => runtime.health,
        identities: () => runtime.identities,
        configure: async ({ settings }, ctx) => {
          await requireOwner(person, messages.message("ownerOnly"), ctx);
          return config.configure({ thing, settings }, ctx);
        },
        testConnection: async (_args, ctx) => {
          await requireOwner(person, messages.message("ownerOnlyTest"), ctx);
          return runtime.testConnection({}, ctx);
        },
        syncNow: async (_args, ctx) => runtime.syncNow({}, ctx),
        revokeSubject: async ({ provider, subject }, ctx) =>
          runtime.revokeSubject({ provider: provider ?? ACCOUNTS_PROVIDER, subject }, ctx),
        listIdentities: async (_args, ctx) => runtime.listIdentities({}, ctx),
      };
    },
    policy: {
      value: {
        fields: POLICY_FIELDS,
        read: async (_thing, ctx) => {
          const current = (await ctx.get(AccountsConfig, {})).settings.value;
          return {
            enabled: current.enabled,
            publicUrl: current.publicUrl,
            ownerIdentity: current.ownerIdentity,
            autoProvision: current.autoProvision,
            directoryUrl: current.directoryUrl,
            directoryScope: current.directoryScope,
            accessMirrorUrl: current.accessMirrorUrl,
            syncIntervalSeconds: current.syncIntervalSeconds,
          };
        },
        apply: async (_thing, values, ctx) => {
          const config = await ctx.get(AccountsConfig, {});
          const current = config.settings.value;
          const next = {
            enabled: values.enabled ?? current.enabled,
            publicUrl: values.publicUrl ?? current.publicUrl,
            ownerIdentity: values.ownerIdentity ?? current.ownerIdentity,
            autoProvision: values.autoProvision ?? current.autoProvision,
            directoryUrl: values.directoryUrl ?? current.directoryUrl,
            directoryScope: values.directoryScope ?? current.directoryScope,
            accessMirrorUrl: values.accessMirrorUrl ?? current.accessMirrorUrl,
            syncIntervalSeconds: String(values.syncIntervalSeconds ?? current.syncIntervalSeconds),
          };
          await config.applyPolicy(next, ctx);
          const applied: { -readonly [K in PolicyFieldName]?: Applied } = {};
          for (const field of POLICY_FIELD_NAMES) {
            if (values[field] !== undefined) {
              applied[field] = WRITTEN;
            }
          }
          return applied;
        },
      },
      lock: { withholds: [] },
    },
  });
}

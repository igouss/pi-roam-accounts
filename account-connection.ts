import { bool, type FacetHost, int, type PiRoamPrincipal, str } from "@earendil-works/pi-roam/v1";
import { thingServer } from "@earendil-works/pi-roam/v1/server";
import { createPolicyValue, requireOwner } from "@igouss/pi-roam-kit/server/config";
import { AccountsConfig, AccountsRuntime } from "./contract.server.ts";
import { AccountConnection, AutoProvisionPolicy } from "./contract.ts";
import { messages } from "./messages.ts";
import { ACCOUNTS_PROVIDER } from "./plugin.ts";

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
          await requireOwner(person, "igouss.accounts", messages.message("ownerOnly"), ctx);
          return config.configure({ thing, settings }, ctx);
        },
        testConnection: async (_args, ctx) => {
          await requireOwner(person, "igouss.accounts", messages.message("ownerOnlyTest"), ctx);
          return runtime.testConnection({}, ctx);
        },
        syncNow: async (_args, ctx) => runtime.syncNow({}, ctx),
        revokeSubject: async ({ provider, subject }, ctx) =>
          runtime.revokeSubject({ provider: provider ?? ACCOUNTS_PROVIDER, subject }, ctx),
        listIdentities: async (_args, ctx) => runtime.listIdentities({}, ctx),
      };
    },
    policy: {
      value: createPolicyValue({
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
        },
      }),
      lock: { withholds: [] },
    },
  });
}

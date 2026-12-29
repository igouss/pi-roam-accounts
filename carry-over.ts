import {
  bool,
  contribute,
  type FacetHost,
  int,
  nul,
  obj,
  type PiRoamPrincipal,
  str,
  union,
  until,
} from "@earendil-works/pi-roam/v1";
import { OneThing } from "@earendil-works/pi-roam/v1/server";
import { RestoreCarryOvers, restoreCarryOver } from "@earendil-works/pi-roam/v1/server/backup";
import { AccountsConfig } from "./contract.server.ts";
import { AccountConnection, AutoProvisionPolicy } from "./contract.ts";
import { accountsPlugin } from "./plugin.ts";

/** Sealed carry-over record preserving External Accounts settings and vault secrets across backup restore. */
export const AccountsCarryOverRecord = obj({
  enabled: bool(),
  publicUrl: str(),
  ownerIdentity: str(),
  autoProvision: AutoProvisionPolicy,
  directoryUrl: str(),
  directoryScope: str(),
  accessMirrorUrl: str(),
  syncIntervalSeconds: int(),
  directoryToken: union([str(), nul()]),
  accessSecret: union([str(), nul()]),
  proxySecret: union([str(), nul()]),
});

/** Builds the `RestoreCarryOvers` handler for `igouss.accounts` (`stage: "sign-ins"`). */
export function accountsCarryOver() {
  return restoreCarryOver(AccountsCarryOverRecord, {
    name: accountsPlugin.id("connection"),
    stage: "sign-ins",
    exported: async (ctx) => {
      const config = await ctx.get(AccountsConfig, {});
      const settings = config.settings.value;
      const hasAny =
        settings.enabled ||
        settings.publicUrl.length > 0 ||
        settings.directoryUrl.length > 0 ||
        settings.hasDirectoryToken ||
        settings.hasAccessSecret ||
        settings.hasProxySecret;
      if (!hasAny) {
        return null;
      }
      const [directoryToken, accessSecret, proxySecret] = await Promise.all([
        config.secret({ slot: "directoryToken" }, ctx),
        config.secret({ slot: "accessSecret" }, ctx),
        config.secret({ slot: "proxySecret" }, ctx),
      ]);
      return {
        enabled: settings.enabled,
        publicUrl: settings.publicUrl,
        ownerIdentity: settings.ownerIdentity,
        autoProvision: settings.autoProvision,
        directoryUrl: settings.directoryUrl,
        directoryScope: settings.directoryScope,
        accessMirrorUrl: settings.accessMirrorUrl,
        syncIntervalSeconds: settings.syncIntervalSeconds,
        directoryToken: directoryToken.length > 0 ? directoryToken : null,
        accessSecret: accessSecret.length > 0 ? accessSecret : null,
        proxySecret: proxySecret.length > 0 ? proxySecret : null,
      };
    },
    apply: async (record, ctx) => {
      const config = await ctx.get(AccountsConfig, {});
      const one = await ctx.get(OneThing, { kind: AccountConnection.name });
      const thing = await until(one.thing, (id) => id.length > 0, ctx);
      await config.configure(
        {
          thing,
          settings: {
            enabled: record.enabled,
            publicUrl: record.publicUrl,
            ownerIdentity: record.ownerIdentity,
            autoProvision: record.autoProvision,
            directoryUrl: record.directoryUrl,
            directoryScope: record.directoryScope,
            accessMirrorUrl: record.accessMirrorUrl,
            syncIntervalSeconds: record.syncIntervalSeconds,
            ...(record.directoryToken === null
              ? {}
              : { directoryToken: { kind: "set", value: record.directoryToken } }),
            ...(record.accessSecret === null
              ? {}
              : { accessSecret: { kind: "set", value: record.accessSecret } }),
            ...(record.proxySecret === null
              ? {}
              : { proxySecret: { kind: "set", value: record.proxySecret } }),
          },
        },
        ctx,
      );
    },
  });
}

/** Registers `igouss.accounts`'s restore carry-over contributor on the server host. */
export function serveAccountsCarryOver(host: FacetHost<PiRoamPrincipal>): void {
  contribute(host, accountsPlugin.id("carry-over"), (self) => {
    self.contribute(RestoreCarryOvers, [accountsCarryOver()]);
  });
}

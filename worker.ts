import {
  agentKind,
  agentTool,
  arr,
  defineFacet,
  described,
  obj,
  opt,
  str,
  Workspace,
} from "@earendil-works/pi-roam/v1";
import { chord } from "@earendil-works/pi-roam/v1/worker";
import {
  answered,
  defineTool,
  getThingWith,
  thingTools,
} from "@earendil-works/pi-roam/v1/worker/harness";
import {
  AccountConnection,
  AccountConnectionId,
  AccountSettings,
  ConnectionHealth,
  IdentityAuditRow,
  RevokeResult,
  SyncNowResult,
} from "./contract.ts";

const CONNECTION_FROM =
  `\`connection\` from ${agentTool(Workspace.name, "things")}({ kind: "${agentKind(AccountConnection.name)}" }) ` +
  "(the seeded Global Accounts thing)";

const ConnectionParam = described(
  AccountConnectionId,
  `The Accounts connection: ${CONNECTION_FROM}.`,
);

export default defineFacet((_host, self) => {
  thingTools(self, AccountConnection, {
    description:
      "External Accounts: Tailscale Serve identity federation, external directory/group sync, " +
      "and access-revocation mirroring (Admin only; never exposes stored secrets or sign-in tokens).",
    tools: () => [statusTool(), syncNowTool(), revokeSubjectTool(), listIdentitiesTool()],
  });
});

function statusTool() {
  return defineTool({
    name: "status",
    description:
      `Reads non-secret connection settings and live sync/access-mirror health (${CONNECTION_FROM}; ` +
      "needs Admin at Global).",
    parameters: obj({ connection: ConnectionParam }),
    structuredOutputSchema: obj({
      settings: AccountSettings,
      health: ConnectionHealth,
    }),
    replay: "safe",
    execute: async ({ connection }, _api, context) =>
      answered(
        await chord(async (ctx) => {
          const access = await getThingWith(AccountConnection, connection, "adminTools", ctx);
          return {
            settings: access.settings.value,
            health: access.health.value,
          };
        }, context),
      ),
  });
}

function syncNowTool() {
  return defineTool({
    name: "sync-now",
    description:
      `Triggers an immediate external directory roster/group sync and access-mirror push (${CONNECTION_FROM}; ` +
      "needs Admin at Global).",
    parameters: obj({ connection: ConnectionParam }),
    structuredOutputSchema: SyncNowResult,
    execute: async ({ connection }, _api, context) =>
      answered(
        await chord(async (ctx) => {
          const access = await getThingWith(AccountConnection, connection, "adminTools", ctx);
          return access.syncNow({}, ctx);
        }, context),
      ),
  });
}

function revokeSubjectTool() {
  return defineTool({
    name: "revoke-subject",
    description:
      "Revokes all active Pi Roam sign-ins for an external subject and updates the mirrored access set " +
      `(${CONNECTION_FROM}; needs Admin at Global).`,
    parameters: obj({
      connection: ConnectionParam,
      subject: described(
        str({ min: 1, max: 256 }),
        "External subject / Tailscale login or guest admission ID to revoke.",
      ),
      provider: opt(
        described(
          str({ min: 1, max: 200 }),
          "Optional provider name (defaults to `accounts`; use `igouss.accounts.admission` for guests).",
        ),
      ),
    }),
    structuredOutputSchema: RevokeResult,
    execute: async ({ connection, subject, provider }, _api, context) =>
      answered(
        await chord(async (ctx) => {
          const access = await getThingWith(AccountConnection, connection, "adminTools", ctx);
          return access.revokeSubject(
            provider === undefined ? { subject } : { provider, subject },
            ctx,
          );
        }, context),
      ),
  });
}

function listIdentitiesTool() {
  return defineTool({
    name: "list-identities",
    description:
      `Lists linked external identities, active sign-in counts, and role presence (${CONNECTION_FROM}; ` +
      "needs Admin at Global; never returns tokens or secrets).",
    parameters: obj({ connection: ConnectionParam }),
    structuredOutputSchema: obj({ identities: arr(IdentityAuditRow) }),
    replay: "safe",
    execute: async ({ connection }, _api, context) =>
      answered({
        identities: await chord(async (ctx) => {
          const access = await getThingWith(AccountConnection, connection, "adminTools", ctx);
          return access.listIdentities({}, ctx);
        }, context),
      }),
  });
}

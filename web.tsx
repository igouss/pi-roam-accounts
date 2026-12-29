import { agentTool, defineFacet, Translations } from "@earendil-works/pi-roam/v1";
import { CloudSyncIcon, thingPage } from "@earendil-works/pi-roam/v1/web";
import { thingMention } from "@earendil-works/pi-roam/v1/web/mentions";
import { toolCard } from "@earendil-works/pi-roam/v1/web/transcript";
import { AccountConnectionSettings, SETTINGS_READ } from "./account-settings.tsx";
import { AccountConnection } from "./contract.ts";
import { messages } from "./messages.ts";

function strArg(args: Record<string, unknown>, key: string): string | undefined {
  const value = args[key];
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;
}

export default defineFacet((_host, self) => {
  thingPage(self, AccountConnection, {
    title: messages.message("connectionTitle"),
    icon: CloudSyncIcon,
    views: [],
    configuration: true,
    settings: { component: AccountConnectionSettings, read: SETTINGS_READ },
  });
  thingMention(self, AccountConnection, {
    title: messages.message("connectionTitle"),
    icon: CloudSyncIcon,
  });
  toolCard(self, agentTool(AccountConnection.name, "status"), {
    describe: () => ({
      kind: "read",
      verb: messages.message("cardStatus"),
    }),
  });
  toolCard(self, agentTool(AccountConnection.name, "sync-now"), {
    describe: () => ({
      kind: "edit",
      verb: messages.message("cardSyncNow"),
    }),
  });
  toolCard(self, agentTool(AccountConnection.name, "revoke-subject"), {
    describe: (call) => ({
      kind: "edit",
      verb: messages.message("cardRevokeSubject"),
      object: strArg(call.args, "subject"),
    }),
  });
  toolCard(self, agentTool(AccountConnection.name, "list-identities"), {
    describe: () => ({
      kind: "read",
      verb: messages.message("cardListIdentities"),
    }),
  });
  self.contribute(Translations, messages.translations);
});

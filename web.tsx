import { defineFacet, Translations } from "@earendil-works/pi-roam/v1";
import { CloudSyncIcon, thingPage } from "@earendil-works/pi-roam/v1/web";
import { AccountConnectionSettings, SETTINGS_READ } from "./account-settings.tsx";
import { AccountConnection } from "./contract.ts";
import { messages } from "./messages.ts";

export default defineFacet((_host, self) => {
  thingPage(self, AccountConnection, {
    title: messages.message("connectionTitle"),
    icon: CloudSyncIcon,
    views: [],
    configuration: true,
    settings: { component: AccountConnectionSettings, read: SETTINGS_READ },
  });
  self.contribute(Translations, messages.translations);
});

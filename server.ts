import { defineFacet } from "@earendil-works/pi-roam/v1";
import { serveAccountsRuntime, serveReportedAccess } from "./access-mirror.ts";
import { serveAccountConnection } from "./account-connection.ts";
import { serveAccountsCarryOver } from "./carry-over.ts";
import { serveAccountsConfig } from "./config-store.ts";
import { serveSignInProvider } from "./sign-in-provider.ts";

export default defineFacet((host) => {
  serveAccountsConfig(host);
  serveReportedAccess(host);
  serveAccountsRuntime(host);
  serveSignInProvider(host);
  serveAccountConnection(host);
  serveAccountsCarryOver(host);
});

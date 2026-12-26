import { plugin } from "@earendil-works/pi-roam/v1";

/** Single source of truth for all `igouss.accounts` plugin names and IDs. */
export const accountsPlugin = plugin("igouss.accounts");

/** Primary sign-in provider name served at `/_pi-roam/sign-in/accounts/`. */
export const ACCOUNTS_PROVIDER = "accounts";

/** Relayed sign-in route name served by `pi.sign-in` at `/_pi-roam/sign-in/accounts-relay/`. */
export const ACCOUNTS_RELAY_ROUTE = "accounts-relay";

/** Provider name for machine owner sign-ins issued via Tailscale Serve / relayed proxy. */
export const ACCOUNTS_OWNER_PROVIDER = accountsPlugin.id("owner");

/** Provider name for guest admission identities created through invite links. */
export const ACCOUNTS_ADMISSION_PROVIDER = accountsPlugin.id("admission");

/** Chord HTTP relay provenance name for requests verified by this plugin's HttpRelay. */
export const ACCOUNTS_RELAY_NAME = accountsPlugin.name;

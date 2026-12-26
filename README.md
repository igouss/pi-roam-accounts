# External Accounts

Self-hosted external account management for Pi Roam: Tailscale Serve identity federation, external user/group directory sync, `RelayedIdentities`, guest invite admissions, public URLs, and access-revocation mirroring.

`igouss.accounts` replaces Radius's account, roster, public-URL, and access-mirroring responsibilities while keeping Pi Roam strictly focused on self-hosted identity and authorization (no Radius inference gateway, machines, or cloud backups).

## Security Model (First-Principles Invariants)

1. **Rule 1 — The Pi decides, the external gateway mirrors**
   - Pi Roam's Places/Things/Roles tree (`RolePersons` + live guest admission `SignIns`) is the single source of truth for authorization.
   - Whenever roles, linked identities, or live guest admissions change, the plugin pushes a complete idempotent snapshot `{ "users": string[], "admissions": string[] }` (`PUT` to `accessMirrorUrl`) and answers authenticated `GET /_pi-roam/accounts/forward-auth` checks.
   - Revoking a person's last role or revoking an admission immediately removes them from the mirrored access set and causes `forward-auth` to return `403`.
   - Disabling the connection or losing directory connectivity fails closed by setting `PluginGroupSources` to `null`, suspending external group access immediately.

2. **Rule 2 — A sign-in token belongs to its verified identity**
   - Direct Tailscale Serve sign-in (`POST /_pi-roam/sign-in/accounts/auto`) validates that the request `Host` matches `publicUrl`, enforces CSRF `Origin` / `Sec-Fetch-Site`, requires a non-empty `Tailscale-User-Login`, and verifies `X-Pi-Accounts-Secret` in constant time whenever `proxySecret` is configured.
   - Relayed proxy mode registers both a Chord `HttpRelay` (verifying `X-Pi-Accounts-Secret` and `X-Forwarded-Host` on loopback forwarded requests) and `RelayedIdentities` (`/_pi-roam/sign-in/accounts-relay/`). Pi Roam's built-in `pi.sign-in` enforces that any sign-in token presented on a relayed request is honored **only** if it belongs to the exact verified `(provider, subject)` identity.
   - Invite links never redeem on `GET` (protecting against chat link previews and scanners); redemption happens only on explicit `POST /_pi-roam/invite/` and binds anonymous guests to `igouss.accounts.admission` identities.
   - Credentials (`directoryToken`, `accessSecret`, `proxySecret`) are stored exclusively in Pi Roam's `Secrets` vault and are never written in plaintext to SQLite or exposed in browser state or agent tools.

## Zero-Click Declarative Configuration (Nix / `devbox-nix` / `pi.json`)

The plugin works declaratively with zero manual UI setup via environment variables or `pi.json` policy.

### Environment Variables

| Variable                                | Description                                                                                                                     | Default     |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| `PI_ROAM_PUBLIC_URL`                    | External HTTPS origin served by Tailscale Serve (e.g. `https://pi-roam.mist-walleye.ts.net`)                                    | `""`        |
| `PI_ROAM_ACCOUNTS_OWNER`                | External identity (Tailscale login / email) mapped to the Pi machine owner                                                      | `""`        |
| `PI_ROAM_ACCOUNTS_ENABLED`              | Master enable flag (`true` / `false`)                                                                                           | `true`      |
| `PI_ROAM_ACCOUNTS_AUTO_PROVISION`       | `"person"` (auto-create Person on first verified login) or `"none"` (pre-synced roster + invited guests only)                   | `"person"`  |
| `PI_ROAM_ACCOUNTS_DIRECTORY_URL`        | Base URL of external user/group directory API                                                                                   | `""`        |
| `PI_ROAM_ACCOUNTS_DIRECTORY_SCOPE`      | Roster scope identifier for `PluginRosterScope`                                                                                 | `"default"` |
| `PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN_FILE` | Path to file containing directory API bearer token (e.g. systemd `LoadCredential=` `%d/directory-token`; preferred over env)    | `""`        |
| `PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN`      | Inline bearer token for directory API (fallback when `*_FILE` is unset, or configure in Pi Secrets vault via UI)                | `""`        |
| `PI_ROAM_ACCOUNTS_ACCESS_MIRROR_URL`    | Outbound `PUT` endpoint receiving `{ users, admissions }` snapshots                                                             | `""`        |
| `PI_ROAM_ACCOUNTS_ACCESS_SECRET_FILE`   | Path to file containing shared bearer secret for access mirror pushes, `/revoke`, and `/forward-auth` (preferred over env)      | `""`        |
| `PI_ROAM_ACCOUNTS_ACCESS_SECRET`        | Inline shared bearer secret for access mirror pushes, `/revoke` webhook, and `/forward-auth`                                    | `""`        |
| `PI_ROAM_ACCOUNTS_PROXY_SECRET_FILE`    | Path to file containing shared `X-Pi-Accounts-Secret` secret (only for reverse proxies that inject it; leave unset on TS Serve) | `""`        |
| `PI_ROAM_ACCOUNTS_PROXY_SECRET`         | Inline shared secret verified on `X-Pi-Accounts-Secret` for relayed loopback requests and `/auto` (leave unset on TS Serve)     | `""`        |
| `PI_ROAM_ACCOUNTS_SYNC_INTERVAL_SEC`    | Periodic directory sync interval in seconds (`15`–`86400`)                                                                      | `300`       |

### `pi.json` Policy Snippet

```jsonc
{
  "kinds": {
    "igouss.accounts.connection": {
      "value": {
        "enabled": true,
        "publicUrl": "https://pi-roam.mist-walleye.ts.net",
        "ownerIdentity": "owner@example.com",
        "autoProvision": "person",
        "directoryUrl": "https://accounts.mist-walleye.ts.net",
        "directoryScope": "tailnet",
        "accessMirrorUrl": "https://accounts.mist-walleye.ts.net/v1/access",
        "syncIntervalSeconds": 300
      }
    }
  }
}
```

### `devbox-nix` Example

```nix
devbox.services.piRoam.extraEnv = {
  PI_ROAM_ACCOUNTS_OWNER = "owner@example.com";
  PI_ROAM_ACCOUNTS_AUTO_PROVISION = "person";
  PI_ROAM_ACCOUNTS_DIRECTORY_URL = "https://accounts.mist-walleye.ts.net";
  PI_ROAM_ACCOUNTS_ACCESS_MIRROR_URL = "https://accounts.mist-walleye.ts.net/v1/access";
};
```

## Reverse Proxy & Ingress Snippets

### Tailscale Serve (Direct Host Pass-Through)

```sh
tailscale serve --bg --https=443 http://127.0.0.1:8799
# or as a Tailscale Service:
tailscale serve --service=svc:pi-roam --https=443 http://127.0.0.1:8799
```

Tailscale Serve forwards `Host: <node>.<tailnet>.ts.net`, `Tailscale-User-Login`, and `Tailscale-User-Name` over loopback to Pi Roam. This plugin registers the public hostname in `Http.hosts`, publishes the origin to `PublicAddresses`, and installs a `signedOut` head script that posts to `/_pi-roam/sign-in/accounts/auto`.

> **Important — Tailscale Serve vs. `PI_ROAM_ACCOUNTS_PROXY_SECRET`:**
> When fronting `pi-roam` directly with `tailscale serve` (including `tailscale serve --service=svc:pi-roam`), Tailscale Serve **cannot inject custom headers** such as `X-Pi-Accounts-Secret`.
> - **Keep `PI_ROAM_ACCOUNTS_PROXY_SECRET` (and `PI_ROAM_ACCOUNTS_PROXY_SECRET_FILE`) unset** in direct Tailscale Serve mode — if set, `POST /_pi-roam/sign-in/accounts/auto` enforces `X-Pi-Accounts-Secret` and fails every sign-in attempt with `invalid_proxy_secret`.
> - **Still set `PI_ROAM_ACCOUNTS_ACCESS_SECRET` (or `PI_ROAM_ACCOUNTS_ACCESS_SECRET_FILE`)** to lock down `/_pi-roam/accounts/forward-auth`, `/_pi-roam/sign-in/accounts/revoke`, and outbound access mirror pushes.
> - Only configure `PI_ROAM_ACCOUNTS_PROXY_SECRET` when fronting `pi-roam` with an authenticating reverse proxy (such as Caddy or Nginx below) that injects `X-Pi-Accounts-Secret`.

### Authenticating Reverse Proxy (Relayed Mode + `forward_auth`)

For strict Rule 2 relayed provenance (binding every sign-in token to the proxy-verified identity) and `forward_auth` enforcement, forward over loopback to `127.0.0.1:8799` with `Host: 127.0.0.1:8799`, `X-Forwarded-Host: pi-roam.mist-walleye.ts.net`, `X-Pi-Accounts-Secret: <proxySecret>`, and `Tailscale-User-Login`:

```caddyfile
pi-roam.mist-walleye.ts.net {
  @protected not path /_pi-roam/invite* /_pi-roam/sign-in/*
  forward_auth @protected 127.0.0.1:8799 {
    uri /_pi-roam/accounts/forward-auth
    header_up Authorization "Bearer {$PI_ROAM_ACCOUNTS_ACCESS_SECRET}"
    header_up Tailscale-User-Login {http.request.header.Tailscale-User-Login}
    header_up X-Pi-Accounts-Admission {http.request.header.X-Pi-Accounts-Admission}
  }

  reverse_proxy 127.0.0.1:8799 {
    header_up Host 127.0.0.1:8799
    header_up X-Forwarded-Host {host}
    header_up X-Pi-Accounts-Secret {$PI_ROAM_ACCOUNTS_PROXY_SECRET}
  }
}
```

## External Directory & Access Mirror API Contract

### `GET <directoryUrl>/v1/users`

```json
{
  "users": [
    {
      "subject": "alice@example.com",
      "name": "Alice Example",
      "disabled": false,
      "groups": ["eng"]
    }
  ]
}
```

Users with `"disabled": true` are excluded from `syncPeople` and immediately have all active sign-ins revoked via `SignInFlow.revokeIdentity`.

### `GET <directoryUrl>/v1/groups`

```json
{
  "groups": [
    {
      "id": "eng",
      "name": "Engineering",
      "members": ["alice@example.com"]
    }
  ]
}
```

### `PUT <accessMirrorUrl>` (Outbound Snapshot)

```json
{
  "users": ["alice@example.com"],
  "admissions": ["guest-admission-id"]
}
```

### `POST /_pi-roam/sign-in/accounts/revoke` (Inbound Back-Channel Webhook)

Authenticated with `Authorization: Bearer <accessSecret>` (or `<directoryToken>`):

```json
{
  "subject": "alice@example.com",
  "provider": "accounts"
}
```

## Admin Code Mode Tools

The `worker.ts` facet exposes Admin-only tools for `AccountConnection` (never returning secrets or sign-in tokens):

- `status` — non-secret configuration and sync/mirror health
- `sync-now` — trigger an immediate roster sync and access mirror push
- `revoke-subject` — revoke all active sign-ins for an external subject or guest admission
- `list-identities` — list linked identities, active sign-in counts, and role presence

## Development & Verification

```sh
npm run check
npm test
npm run test:page
```

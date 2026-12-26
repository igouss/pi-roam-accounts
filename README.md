# External Accounts (`igouss.accounts`)

Self-hosted external account management for Pi Roam: Tailscale Serve identity federation, external user/group directory sync, relayed identities, guest invite admissions, public URLs, and access-revocation mirroring.

## Security Invariants

1. **Rule 1 — The Pi decides, the external gateway mirrors:** Pi Roam's Places/Things/Roles and live guest admissions are the single source of truth; changes push idempotent access snapshots to the mirror endpoint and fail closed when directory connectivity drops.
2. **Rule 2 — A sign-in token belongs to its verified identity:** Direct and relayed sign-ins verify host, CSRF, and verified identity provenance; invite links redeem only on explicit `POST`; all secrets live in Pi Roam's `Secrets` vault or credential files—never plaintext SQLite, browser state, or agent tools.

## Configuration & Integration

- **Config & schemas:** Read the server/config source for supported `PI_ROAM_ACCOUNTS_*` environment variables, `pi.json` policy keys, directory/mirror payloads, and admin Code Mode tools.
- **Direct Tailscale Serve vs. authenticating reverse proxy:** Keep `PI_ROAM_ACCOUNTS_PROXY_SECRET*` unset when fronting Pi Roam directly with `tailscale serve` (which does not inject custom headers); still set `PI_ROAM_ACCOUNTS_ACCESS_SECRET*` to protect revocation, mirror, and forward-auth endpoints.

## Verification

```sh
npm run check
npm test
npm run test:page
```

# ThreatLocker PortalAPI spec (third-party mirror)

These files are **not from ThreatLocker**. They come from the API Evangelist / APIs.io catalogue:

- Index: https://github.com/api-evangelist/threatlocker
- Provider page: https://apis.io/providers/threatlocker/
- Files: https://artifacts.apis.io/threatlocker/ (downloaded 2026-12-01)

API Evangelist says it split them from ThreatLocker's own `threatlocker-portal-openapi-original.json`.
That original was not reachable when these were downloaded.

| File | What it is |
|---|---|
| `<group>.yml` (18 files) | OpenAPI 3 paths for one Portal API group, 83 operations in all, under `/portalapi/` |
| `threatlocker-authentication.yml` | The three header schemes: `Authorization` (raw token), `ManagedOrganizationId`, `OverrideManagedOrganizationId` |
| `threatlocker-conventions.yml`, `threatlocker-data-model.yml`, `threatlocker-problem-types.yml` | API Evangelist's own analysis, not vendor material |

**Unverified.** The full vendor spec is only shown to a signed-in portal session
(`https://portalapi.<instance>.threatlocker.com/swagger`). Diff these files against that export
before relying on any detail, in particular response shapes (the mirror declares none).

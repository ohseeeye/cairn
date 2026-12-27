# Cairn — Future Ideas

Tracked design ideas and potential enhancements that are intentionally out of
scope for the current milestone.

## 1. OCI Bearer Token Exchange Endpoint (`/auth/token`) & OIDC

Today Cairn challenges `/v2/` requests with `WWW-Authenticate: Basic realm="cairn"`
and accepts HTTP Basic (`alice:<password>` or `__token__:<api-token>`) as well as
direct `Authorization: Bearer <api-token>` headers, enforcing unified
repository-scoped `permissions` across `/v2/` and `/pkg/*`.

A future enhancement can add a built-in Docker/OCI Distribution Token Service
endpoint (for example `/auth/token`):

- Respond to unauthenticated `/v2/` requests with:
  `WWW-Authenticate: Bearer realm="<external_url>/auth/token",service="cairn",scope="repository:<repo>:<actions>"`.
- Exchange HTTP Basic credentials, static `cairn_...` API tokens, or configured
  `auth.anonymous` grants at `/auth/token` for short-lived signed JWTs
  (HMAC-SHA256 or Ed25519) whose `access` claims are narrowed to the
  intersection of the requested `scope` and the principal's `permissions`.
- Keep accepting direct `Authorization: Basic` and static `cairn_...` Bearer
  tokens alongside issued JWTs so non-OCI package clients (`npm`, `cargo`,
  `twine`, `dotnet`) require no changes.
- Extend `/auth/token` to support external OIDC identity providers (such as
  GitHub Actions OIDC or Kubernetes service account tokens) mapped to
  repository `permissions` without storing long-lived secrets in CI.

## 2. PostgreSQL Metadata & Discovery Backend

Cairn's internal [storage](../internal/storage/storage.go) interfaces
(`CatalogSearch` and `ManifestSearch`) are currently implemented by the SQLite
backend (`internal/storage/sqlite`). A future `internal/storage/postgres`
implementation (paired with S3/object storage for blobs) would enable
multi-instance HA deployments with full indexed package search and catalog
discovery without local disk state.

## 3. Package-Aware Web UI

Extend the embedded web interface beyond raw OCI repositories to leverage
`CatalogSearch` and `ManifestSearch`:

- Ecosystem badges (`OCI`, `Go`, `npm`, `PyPI`, `Cargo`, `NuGet`) and filtering
  by artifact type.
- Package-friendly detail views (latest version, dist-tags, yanked/unlisted
  state, distribution files, copyable install/publish snippets).
- Optional dynamic user and scoped API token management backed by Cairn's
  database.

## 4. Additional Forge Ecosystems

- **Git HTTP hosting** (smart HTTP protocol) alongside package artifacts.
- **Additional package managers:** Maven, RubyGems, Composer, Debian (APT),
  Alpine (APK), RPM, Conda, and Terraform provider/module registries.

## 5. Multi-Cloud Pool Backbone (Optional Mesh Networking)

Client-facing listeners stay plain HTTP behind a reverse proxy (Caddy, nginx,
Tailscale Serve). For multi-cloud / disparate-cluster deployments, an optional
mesh overlay (such as `tsnet` or WireGuard) could be reintroduced specifically
as a private pool-replication backbone rather than a user-facing registry
endpoint.

## 6. Garbage Collection, Retention Policies, & Webhooks

- Scheduled garbage collection for unreferenced blobs and untagged manifests.
- Per-repository retention rules (keep last *N* tags, expire old prereleases,
  immutability locks).
- Outbound webhooks on package/image publish, yank/unlist, and delete events.

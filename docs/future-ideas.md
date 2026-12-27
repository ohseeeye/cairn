# Cairn — Roadmap & Future Ideas

A living checklist of planned hardening work, UI improvements, and longer-term
ideas. Items are checked off as they land.

---

## Hardening & Production Readiness

- [x] **Stream package uploads & pull-through caches directly to the OCI blob store** — replace `io.ReadAll` RAM buffers and `/tmp` temp files with `oci.Registry.PushBlobChunked` (+ `GetBlobRange` / zero-copy `MountBlob` for ZIP-based Go/NuGet uploads) so Cairn runs cleanly in cloud containers with minimal RAM and no ephemeral disk.
- [x] **Enforce scoped permissions in `ociui`** — wrap the web UI's `oci.Registry` backend with a `Principal`-aware permission filter so `pull`-only users cannot see restricted repositories or trigger management/delete actions.
- [ ] **Garbage collection for superseded `_index` manifests & unreferenced blobs** — CAS updates to package `_index` manifests and multi-file PyPI releases leave superseded manifests/blobs behind until swept; add a `cairn gc` command and/or optional background sweep.
- [x] **Repeatable real-CLI E2E test suite & live upstream smoke tests** — check in a runnable Docker-based E2E harness (`scripts/e2e/`) testing real `go`, `npm`, `twine`/`pip`, `cargo`, and `dotnet` clients (both unauthenticated and scoped-auth) plus live pull-through checks against `proxy.golang.org`, `registry.npmjs.org`, `pypi.org/simple`, `index.crates.io`, and `api.nuget.org`.
- [ ] **Operational basics** — `/healthz` and `/readyz` endpoints *(done)*; remaining: structured HTTP access logging and pull-through cache size limits / eviction policies.

---

## Package-Aware Forge UI

Keep `ociui` for deep OCI inspection (layers, filesystems, manifests, SBOMs,
signatures) and layer a clean, package-aware Cairn UI in front of it powered by
`CatalogSearch` and `ManifestSearch` (no ugly YAML/config editor forms):

- [ ] **Unified catalog home page** — search box, ecosystem filter pills (`All`, `Containers`, `Go`, `npm`, `PyPI`, `Cargo`, `NuGet`), ecosystem badges, latest version, and last-updated timestamp.
- [ ] **Package detail pages** — README/description, version list (dist-tags, yanked/unlisted status, uploaded wheels/sdists), copyable client setup & install snippets, and an **"Inspect OCI artifact →"** link into `ociui`.
- [ ] **Read-only registry status page** — display enabled ecosystems, configured upstreams, storage backend, and auth mode without mutating config.

---

## Auth & Identity

- [ ] **OCI Bearer Token Exchange Endpoint (`/auth/token`)** — respond to `/v2/` `401` with `WWW-Authenticate: Bearer realm="<external_url>/auth/token",service="cairn",scope="repository:<repo>:<actions>"`, exchanging Basic credentials, static `cairn_...` tokens, or `auth.anonymous` grants for short-lived signed JWTs narrowed to the intersection of requested `scope` and principal `permissions` (while continuing to accept direct `Basic` and static Bearer tokens).
- [ ] **OIDC / OAuth2 login & CI federation** — delegate human UI logins to an external IdP (Pocket ID, Authelia, Authentik, GitHub) with self-service DB-backed personal API tokens, and support GitHub Actions / Kubernetes OIDC token exchange at `/auth/token`.

---

## Storage & Ecosystems

- [ ] **PostgreSQL metadata & discovery backend** — `internal/storage/postgres` implementing `oci.Registry`, `CatalogSearch`, and `ManifestSearch` (paired with S3/object storage for blobs) for multi-instance HA deployments with indexed discovery.
- [ ] **Git HTTP hosting** — smart HTTP Git repositories alongside package artifacts.
- [ ] **Additional package managers** — Maven, RubyGems, Composer, Debian (APT), Alpine (APK), RPM, Conda, and Terraform provider/module registries.
- [ ] **Multi-cloud pool backbone (optional mesh)** — optional `tsnet` / WireGuard overlay strictly for inter-cluster pool replication across disparate clouds (leaving client-facing listeners on plain HTTP behind Caddy/ingress).
- [ ] **Retention policies & webhooks** — keep-last-*N* / prerelease expiration rules, immutability locks, and outbound webhooks on publish/yank/delete events.

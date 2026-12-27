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

- [x] **Unified catalog home page** — search box, ecosystem filter pills (`All`, `OCI`, `Go`, `npm`, `PyPI`, `Cargo`, `NuGet`), ecosystem badges, latest version, and last-updated timestamp.
- [x] **Package detail pages** — README/description, version list (dist-tags, yanked/unlisted status, uploaded wheels/sdists), copyable client setup & install snippets, and an **"Inspect OCI artifact →"** link into `ociui`.
- [x] **Read-only registry status page** — display enabled ecosystems, configured upstreams, storage backend, and auth mode without mutating config.

---

## Auth & Identity

- [ ] **OCI Bearer Token Exchange Endpoint (`/auth/token`)** — respond to `/v2/` `401` with `WWW-Authenticate: Bearer realm="<external_url>/auth/token",service="cairn",scope="repository:<repo>:<actions>"`, exchanging Basic credentials, static `cairn_...` tokens, or `auth.anonymous` grants for short-lived signed JWTs narrowed to the intersection of requested `scope` and principal `permissions` (while continuing to accept direct `Basic` and static Bearer tokens).
- [ ] **OIDC / OAuth2 login & CI federation** — delegate human UI logins to an external IdP (Pocket ID, Authelia, Authentik, GitHub) with self-service DB-backed personal API tokens, and support GitHub Actions / Kubernetes OIDC token exchange at `/auth/token`.

---

## Git Hosting (OCI-Backed)

Store Git repositories directly in OCI storage (`<owner>/<repo>/git`) as
self-contained `.pack` + `.idx` layers referenced by a CAS-updated `_refs`
manifest so multiple stateless nodes share SQLite or S3 storage without NFS or
distributed locks, with a transport-agnostic protocol core shared by HTTP and
SSH:

- [x] **Phase 1 — OCI Pack Store & Smart HTTP (Protocol v1 + v2)** — stream incoming `.pack` blobs directly to OCI (resolving thin packs into self-contained `OFS_DELTA` packs), maintain `_refs` via CAS (`If-Match`), LSM-tree tiered compaction (`L0 → L1 → L2`), Protocol v2 `bundle-uri` S3/CDN clone offload (with `ociserver.Redirecter` presigned redirects on `ocis3`), Smart HTTP v2 (`ls-refs`, `fetch`, `--depth` shallow clones) + v1 fallback + `receive-pack` (`atomic`, `delete-refs`, `side-band-64k`), unified repository-scoped auth (`pull`/`push`), and Git repos in the catalog & status UI.
- [x] **Phase 2 — Code Browsing UI** — full repository browser under `/git/<owner>/<repo>` (`/-/tree/<ref>/<path>`, `/-/blob/<ref>/<path>` with pure-Go Chroma syntax highlighting & clickable line numbers, safe `goldmark` GFM Markdown README rendering with relative link/image rewriting & Mermaid diagrams, `/-/raw/` with sandboxed CSP, `/-/commits/<ref>`, `/-/commit/<sha>` unified diffs, `/-/refs` branch/tag switcher, and on-the-fly `.tar.gz`/`.zip` source archives).
- [ ] **Phase 3 — Embedded SSH Server & Commit/Tag Signing Verification** — pure-Go `golang.org/x/crypto/ssh` listener (`server.ssh.listen`) with shared multi-node host keys, user `ssh_keys` & `gpg_keys` behind a pluggable `IdentityStore`/`KeyStore` interface (YAML-first, DB-ready), SSH `git-upload-pack`/`git-receive-pack` piping into the Phase 1 protocol core, and pure-Go SSH (`SSHSIG`) + OpenPGP signature verification ("Verified" badges in UI + optional signed-push policy).
- [ ] **Phase 4 — Git LFS, Partial Clones & OCI Metadata Referrers** — Git LFS batch API backed 1:1 by OCI blobs (with S3 presigned redirects via `ocis3`), partial clones (`--filter=blob:none`) + splitting large (>1 MiB) Git blobs out of `.pack` files into standalone deduplicated OCI blobs, attaching commit-graph / reachability bitmaps / CI attestations via OCI Referrers, and an optional ephemeral per-node pack cache for multi-GB repos.

---

## Storage & Ecosystems

- [ ] **PostgreSQL metadata & discovery backend** — `internal/storage/postgres` implementing `oci.Registry`, `CatalogSearch`, and `ManifestSearch` (paired with S3/object storage for blobs) for multi-instance HA deployments with indexed discovery.
- [x] **Debian / Ubuntu APT repository (`/pkg/apt`)** — hosted binary `.deb` (`control.tar.{gz,xz,zst}`) and `deb-src` source packages (`.dsc` + tarballs via multipart `POST` or stateless multi-node staged `PUT`), pure-Go OpenPGP `InRelease`/`Release.gpg` signing (`cairn generate-apt-key`, `packages.apt.signing_key_file`, or auto-persisted single-node key), CAS-updated per-dist indexes, S3 presigned redirects, scoped auth, UI integration, and real Debian `apt-get` E2E tests.
- [ ] **Additional package managers** — Maven, RubyGems, Composer, Alpine (APK), RPM, Conda, and Terraform provider/module registries.
- [ ] **Multi-cloud pool backbone (optional mesh)** — optional `tsnet` / WireGuard overlay strictly for inter-cluster pool replication across disparate clouds (leaving client-facing listeners on plain HTTP behind Caddy/ingress).
- [ ] **Retention policies & webhooks** — keep-last-*N* / prerelease expiration rules, immutability locks, and outbound webhooks on publish/yank/delete events.

# Cairn — Roadmap & Future Ideas

A living checklist of planned hardening work, UI improvements, and longer-term
ideas. Items are checked off as they land.

---

## Hardening & Production Readiness

- [x] **Stream package uploads & pull-through caches directly to the OCI blob store** — replace `io.ReadAll` RAM buffers and `/tmp` temp files with `oci.Registry.PushBlobChunked` (+ `GetBlobRange` / zero-copy `MountBlob` for ZIP-based Go/NuGet uploads) so Cairn runs cleanly in cloud containers with minimal RAM and no ephemeral disk.
- [x] **Enforce scoped permissions in `ociui`** — wrap the web UI's `oci.Registry` backend with a `Principal`-aware permission filter so `pull`-only users cannot see restricted repositories or trigger management/delete actions.
- [x] **Garbage collection for superseded `_index` manifests & unreferenced blobs** — optional `storage.GarbageCollector` interface implemented by SQLite (online mark-and-sweep via recursive OCI DAG walk over tags, indexes, and referrers, sweeping superseded manifests, unreferenced blobs, abandoned upload sessions, and empty repos with a configurable `grace_period`) and scheduled automatically on startup via `storage.GCRunner` (`storage.gc` in YAML, surfaced on `/status`).
- [x] **Repeatable real-CLI E2E test suite & live upstream smoke tests** — check in a runnable Docker-based E2E harness (`scripts/e2e/`) testing real `go`, `npm`, `twine`/`pip`, `cargo`, and `dotnet` clients (both unauthenticated and scoped-auth) plus live pull-through checks against `proxy.golang.org`, `registry.npmjs.org`, `pypi.org/simple`, `index.crates.io`, and `api.nuget.org`.
- [ ] **Operational basics** — `/healthz` and `/readyz` endpoints *(done)*; remaining: structured HTTP access logging and pull-through cache size limits / eviction policies.

---

## Package-Aware Forge UI

Unified package-aware Cairn Web UI powered by `CatalogSearch`, `ManifestSearch`,
and direct OCI inspection (no jarring switch to a separate `ociui` theme, and no
ugly YAML/config editor forms):

- [x] **Unified catalog home page** — search box, ecosystem filter pills (`All`, `OCI`, `Git`, `Go`, `npm`, `PyPI`, `Cargo`, `NuGet`, `APT`), ecosystem badges, latest version, and last-updated timestamp.
- [x] **Package detail pages & archive code browser** — README/description, `go.mod` dependency summary for Go modules, version list (dist-tags, yanked/unlisted status, uploaded wheels/sdists), copyable client setup & install snippets, interactive archive file browser with Chroma syntax highlighting (`/-/files/<version>/...` across Go `.zip`, npm `.tgz`, PyPI `.whl`/sdist, Cargo `.crate`, NuGet `.nupkg`), and companion Git repo links.
- [x] **Native OCI Artifact Inspector & Manage UI** — cohesive Cairn-styled `/_oci` explorer, `/<repo>/tags/list` (separating user tags from internal `_index`/`_refs` tags), `/<repo>:<tag>` and `/<repo>@<digest>` manifest/index/config/annotation/referrer views, container tar/gzip/zstd layer filesystem browser (`/-/layer/<digest>`), and inline CSRF-protected, permission-scoped Manage actions (`+ Add Tag`, `Delete Tag`, `Delete Manifest`).
- [x] **Read-only registry status page** — display enabled ecosystems, configured upstreams, storage backend, and auth mode without mutating config.

---

## Auth & Identity

Avoid building user/password/RBAC CRUD inside Cairn by delegating identity to
popular external systems while unifying every auth path onto the same
`auth.Principal` + repository-scoped `permissions` engine across `/v2/`,
`/git/`, `/pkg/*`, and the Web UI:

- [x] **Repository Labels & Label-Based Permissions (ABAC) + Combined Upstream Storage** — unified strict/sparse storage (`sqlite.Registry.SparseView()` on one SQLite pool + shared-prefix `ocis3` handles on S3, enabling cross-dedup of base image blobs), admin-managed `repo -> map[string]string` labels (`storage.LabelStore` backed by SQLite `repo_labels` table or reserved CAS `cairn-internal/labels` manifest on S3/memory), `permissions[].labels` ABAC rules (e.g. `visibility: public`, `project: cairn`) failing closed by default, system `origin=cached` / `upstream=<name>` labels with hosted-overwrite protection, and `All / Hosted / Cached` UI filters + 1-click Public/Private toggle & label editor.
- [ ] **Generic OIDC Login + YAML Permission Mapping (`auth.oidc`)** — single standards-based OIDC client (Discovery + PKCE + JWKS) compatible with lightweight homelab IdPs (**Pocket ID**, **Authelia**, **Tailscale `tsidp`**), self-hosted/enterprise IdPs (**Authentik**, **Keycloak**, **Okta**), and personal accounts (**Google**, plus optional **GitHub** OAuth2 preset). Map both `groups` claims and individual `email`/`sub` identities to repository `permissions` in YAML so solo hobby setups and teams work without a users table.
- [ ] **UI-Minted Scoped Personal, One-Off & Server Tokens (`/tokens`)** — tiny single-table token store (`id`, `owner_sub`, `name`, `sha256_hash`, `permissions`, `expires_at`, `revoked_at` in SQLite / future Postgres) allowing OIDC-authenticated users to mint long-lived or short-lived (`24h`/`30d`/`1y`) revocable `cairn_...` tokens for personal CLIs, one-off scripts, or servers without editing YAML or restarting Cairn (strictly narrowed to a subset of the creator's own permissions, alongside existing static YAML `auth.tokens`).
- [ ] **Zero-Secret Workload Identity (`auth.workload_identities`)** — verify short-lived signed OIDC JWTs directly (via cached JWKS + `aud`/`exp`/`match_claims`) for **GitHub Actions**, **GitLab CI**, **Kubernetes ServiceAccounts**, and OAuth2 **Client Credentials** across `/v2/`, `/git/`, and `/pkg/*` with zero static machine secrets.
- [ ] **`cairn login` CLI & Native Credential Helpers** — `cairn login <url>` (OIDC Device Flow / browser callback) to automatically configure local package CLIs (`~/.npmrc`, `~/.netrc`, Cargo, NuGet, APT) plus native `docker-credential-cairn`, `git-credential-cairn`, and Cargo credential-provider helpers for automatic silent token refresh.
- [x] **Trusted Reverse-Proxy Header Auth (`auth.proxy`)** *(optional)* — trust verified identity headers (`Tailscale-User-Login`, `Remote-User`, `X-Forwarded-User`) strictly from `trusted_cidrs` with per-user repository-scoped `permissions` and optional `default_permissions` (plus `examples/tailscale-compose/` for passwordless Tailscale + Caddy DNS-01 internal custom domains alongside scoped `auth.tokens` for machine/CI access).
- [ ] **OCI Bearer Token Exchange Endpoint (`/auth/token`)** — respond to `/v2/` `401` with `WWW-Authenticate: Bearer realm="<external_url>/auth/token",service="cairn",scope="repository:<repo>:<actions>"`, exchanging Basic credentials, static/UI `cairn_...` tokens, OIDC workload JWTs, or `auth.anonymous` grants for short-lived signed JWTs narrowed to the intersection of requested `scope` and principal `permissions` (while continuing to accept direct `Basic` and Bearer tokens).

---

## Git Hosting (OCI-Backed)

Store Git repositories directly in OCI storage (`<owner>/<repo>/git`) as
self-contained `.pack` + `.idx` layers referenced by a CAS-updated `_refs`
manifest so multiple stateless nodes share SQLite or S3 storage without NFS or
distributed locks, with a transport-agnostic protocol core shared by HTTP and
SSH:

- [x] **Phase 1 — OCI Pack Store & Smart HTTP (Protocol v1 + v2)** — stream incoming `.pack` blobs directly to OCI (resolving thin packs into self-contained `OFS_DELTA` packs), maintain `_refs` via CAS (`If-Match`), LSM-tree tiered compaction (`L0 → L1 → L2`), Protocol v2 `bundle-uri` S3/CDN clone offload (with `ociserver.Redirecter` presigned redirects on `ocis3`), Smart HTTP v2 (`ls-refs`, `fetch`, `--depth` shallow clones) + v1 fallback + `receive-pack` (`atomic`, `delete-refs`, `side-band-64k`), unified repository-scoped auth (`pull`/`push`), and Git repos in the catalog & status UI.
- [x] **Phase 2 — Code Browsing UI** — full repository browser under `/git/<owner>/<repo>` (`/-/tree/<ref>/<path>`, `/-/blob/<ref>/<path>` with pure-Go Chroma syntax highlighting & clickable line numbers, safe `goldmark` GFM Markdown README rendering with relative link/image rewriting & Mermaid diagrams, `/-/raw/` with sandboxed CSP, `/-/commits/<ref>`, `/-/commit/<sha>` unified diffs, `/-/refs` branch/tag switcher, and on-the-fly `.tar.gz`/`.zip` source archives).
- [x] **Phase 3 — Embedded SSH Server & Commit/Tag Signing Verification** — pure-Go `golang.org/x/crypto/ssh` listener (`server.ssh.listen`, `server.ssh.host_key_file`, `server.ssh.external_url`) with auto-persisted Ed25519 host keys, storage-backed user SSH & GPG keys (`storage.UserKeyStore` in SQLite `user_keys` + `cairn-internal/user-keys` CAS manifest fallback on S3/memory, managed live via the `/keys` Web UI without editing YAML), SSH `git-upload-pack`/`git-receive-pack` (Protocol v1 + v2) piping into the Phase 1 protocol core, pure-Go SSH (`SSHSIG`) + OpenPGP signature verification ("Verified" / "Unverified" / "Invalid" badges across commits & signed tags in the UI), and optional `packages.git.require_signed_pushes` enforcement.
- [ ] **Phase 4 — Git LFS, Partial Clones & OCI Metadata Referrers** — Git LFS batch API backed 1:1 by OCI blobs (with S3 presigned redirects via `ocis3`), partial clones (`--filter=blob:none`) + splitting large (>1 MiB) Git blobs out of `.pack` files into standalone deduplicated OCI blobs, projecting valid Git tags (e.g. `v1.0.0`) as secondary OCI tags alongside `_refs` for cosign/SBOM attachment, attaching commit-graph / reachability bitmaps / CI attestations via OCI Referrers, and an optional ephemeral per-node pack cache for multi-GB repos.

---

## CI/CD & Merge Requests

Keep CI 100% locally reproducible using standard **Dockerfile + BuildKit** (inspired by Earthly/Dagger's BuildKit-native model, without inventing a proprietary YAML or SDK DSL) while pairing lightweight forge metadata (SQLite / future Postgres) with Cairn's OCI storage for caches, logs, and artifacts:

- [ ] **Dockerfile / BuildKit-native CI runner (`cairn-runner`)** — triggered on `git receive-pack` ref updates (branches, tags, and later MRs); executes discovered Dockerfiles via a separate rootless `buildkitd` runner with ephemeral repo-scoped Cairn tokens, remote BuildKit layer caching directly inside Cairn's `/v2/` registry (`--cache-from` / `--cache-to`), and live build log streaming + per-job commit status badges in the UI.
- [ ] **Zero-DSL `cairn_*.Dockerfile` convention & `LABEL` metadata** — automatically discover and run any `cairn_<name>.Dockerfile` or `.cairn/<name>.Dockerfile` in the repo (plus optional single-file `cairn.Dockerfile` with `AS ci_<name>` stages when sharing a `base` stage). Use standard Dockerfile `LABEL`s for triggers, dependencies, and publishing with zero extra YAML required:
  - `LABEL cairn.on="push:main,tag:v*"` (ref/event filter)
  - `LABEL cairn.needs="lint,test"` (explicit ordering; by default **Phase 1** runs all non-publishing jobs in parallel and **Phase 2** runs publishing jobs only after Phase 1 passes)
  - `LABEL cairn.publish="npm" | "pypi" | "cargo" | "nuget" | "go" | "apt:<dist>/<comp>" | "oci:<repo>"`
- [ ] **Built-in artifact export & publish helpers** — solve the "build package inside container, publish to Cairn" problem cleanly in two ways:
  1. **Declarative `FROM scratch` artifact stages (`--output`)**: a `cairn_*.Dockerfile` with `LABEL cairn.publish="..."` copies built files (`.tgz` npm packs, `.whl`/`.tar.gz` PyPI dists, `.crate`, `.nupkg`, `.deb`/`.dsc`, Go module zips) into a final `FROM scratch` stage; BuildKit exports the output directory and the runner uploads directly to Cairn's `/pkg/<ecosystem>` (or pushes directly to `/v2/<repo>` for `oci:`) with zero credentials inside the Dockerfile.
  2. **Scoped secret/env injection for native CLIs**: optional uncached publish step with ephemeral Cairn token (`--mount=type=secret,id=cairn_token`) and pre-populated `CAIRN_*` registry env vars for projects that prefer running `npm publish`, `cargo publish`, or `twine upload` directly.
- [ ] **Multi-container integration tests (`compose.ci.yaml`)** — optional escape hatch using standard Docker Compose (locally runnable with `docker compose up --abort-on-container-exit`) for integration tests that need sidecar services like Postgres or Redis.
- [x] **Merge Requests / Pull Requests** — lightweight forge metadata (`storage.MergeRequestStore` in SQLite `merge_requests` + `mr_comments` and `cairn-internal/merge-requests` CAS manifest fallback on S3/memory), live mergeability & 3-way conflict detection, Markdown descriptions & discussion comments, commits/diff view reusing the Git browser (with Verified signature badges), and pure-Go fast-forward / 2-parent merge-commit / squash-merge directly into Cairn's OCI pack store with optional source branch deletion.

---

## Storage & Ecosystems

- [ ] **PostgreSQL metadata & discovery backend** — `internal/storage/postgres` implementing `oci.Registry`, `CatalogSearch`, and `ManifestSearch` (paired with S3/object storage for blobs) for multi-instance HA deployments with indexed discovery.
- [x] **Debian / Ubuntu APT repository (`/pkg/apt`)** — hosted binary `.deb` (`control.tar.{gz,xz,zst}`) and `deb-src` source packages (`.dsc` + tarballs via multipart `POST` or stateless multi-node staged `PUT`), pure-Go OpenPGP `InRelease`/`Release.gpg` signing (`cairn generate-apt-key`, `packages.apt.signing_key_file`, or auto-persisted single-node key), CAS-updated per-dist indexes, S3 presigned redirects, scoped auth, UI integration, and real Debian `apt-get` E2E tests.
- [x] **PHP Composer repository (`/pkg/composer`)** — hosted Composer v2 (`packages.json`, `/p2/<vendor>/<pkg>.json`, `/dist/<vendor>/<pkg>/<ver>.zip`, streaming `.zip` uploads via `PUT /pkg/composer/upload` or `/pkg/composer/<vendor>/<pkg>/<ver>.zip`), Packagist (`https://repo.packagist.org`) pull-through caching with SHA-1 verification, unified ABAC/scoped auth, and Forge UI + ZIP archive file browsing.
- [x] **Maven 2 repository (`/pkg/maven`)** — hosted releases and timestamped `-SNAPSHOT` deployments (`mvn deploy`, Gradle `maven-publish`, sbt, Bazel), streaming artifact uploads with on-the-fly MD5/SHA-1/SHA-256/SHA-512 verification & dynamic sidecar checksum serving, synthesized artifact & SNAPSHOT `maven-metadata.xml`, POM dependency extraction, Maven Central (`https://repo1.maven.org/maven2`) pull-through caching, unified ABAC/scoped auth, and Forge UI + `.jar`/`.war`/`.aar` archive file browsing.
- [x] **RubyGems repository (`/pkg/rubygems`)** — hosted `gem push` / `gem yank` (streaming `.gem` uploads + `metadata.gz` YAML parsing), Bundler Compact Index (`/names`, `/versions`, `/info/<gem>` with `ETag` + `Range`), Marshal 4.8 `specs.4.8.gz` indexes, RubyGems.org (`https://rubygems.org`) pull-through caching (merging local + upstream `/versions`), unified ABAC/scoped auth, and Forge UI + `.gem` (`data.tar.gz`) archive file browsing.
- [x] **Generic Packages / Binary Releases (`/pkg/generic`)** — hosted versioned binary/asset store (`PUT /pkg/generic/<pkg...>/<ver>/<file>`, Markdown `/_notes`, `latest` alias, dynamic `.sha256`/`.sha512`/`SHA256SUMS`, `versions.json`, S3 presigned redirects, unified ABAC/scoped auth, companion Git repo links, and `.tar.gz`/`.zip` archive browsing).
- [ ] **Additional package managers** — RPM (YUM/DNF), Alpine (APK), Conda, and Terraform provider/module registries.
- [ ] **Embedded S3-compatible object buckets (`essthree`)** — bump `github.com/ohseeeye/essthree` to `oci v0.2.8` and mount its OCI B-tree S3 handler (`s3.NewHandler`) on an optional dedicated listener (`server.s3.listen`, routed via e.g. `s3.<domain>` in Caddy to avoid `/` route collisions), wired to Cairn's auth/permissions (SigV4 `auth.s3` keys + optional `auth.proxy` for unsigned Tailscale calls) and surfaced cleanly as a **Buckets / S3** view in Cairn's Catalog UI instead of raw `essthree/t-...` repos.
- [ ] **Multi-cloud pool backbone (optional mesh)** — optional `tsnet` / WireGuard overlay strictly for inter-cluster pool replication across disparate clouds (leaving client-facing listeners on plain HTTP behind Caddy/ingress).
- [x] **Proactive OCI Mirroring (`mirrors.oci`)** — scheduled background sync of explicit upstream OCI repositories and tag lists/globs using `ociclient` + `ocitransfer` (HEAD-first digest comparison to skip unchanged tags, optional `include_referrers`, optional `prune`, `origin=mirrored` read-only protection, and live sync stats on `/status`).
- [ ] **Retention policies & webhooks** — keep-last-*N* / prerelease expiration rules, immutability locks, and outbound webhooks on publish/yank/delete events.

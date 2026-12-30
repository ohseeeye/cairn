<p align="center">
  <img src="./assets/logo.svg" alt="cairn logo" width="96" height="96">
</p>

<h1 align="center">cairn</h1>

<p align="center">
  <strong>An opinionated, single-binary OCI container &amp; package registry built on <a href="https://github.com/ohseeeye/oci"><code>ohseeeye/oci</code></a>.</strong>
</p>

---

Cairn targets the common self-hosted case — personal, homelab, CI, and
small-team registries — with a small, strictly validated YAML configuration:

- **Storage**: `sqlite` (persistent single directory with indexed catalog/manifest discovery, default), `s3` (stateless S3-compatible object store via `ocis3` / `pail-go`), or `memory` (ephemeral)
- **Transport**: plain `http` (default `127.0.0.1:5000`; put a reverse proxy such as Caddy or Tailscale Serve in front for TLS, custom domains, or tailnet access)
- **Auth**: none (default), `auth.basic` (`argon2id` / `bcrypt` hashes or `htpasswd`), `auth.tokens` (Bearer / Cargo / NuGet `X-NuGet-ApiKey` / PyPI `__token__`), and optional repository-scoped `permissions` (`pull`/`push`/`delete`) + `auth.anonymous` rules shared across `/v2/` and `/pkg/*`
- **Packages & Git**: OCI containers/artifacts at `/v2/` plus composable registries backed directly by OCI storage — **Git Smart HTTP** (`/git`), **Go modules** (`/pkg/go`), **npm** (`/pkg/npm`), **PyPI** (`/pkg/pypi`), **Cargo** (`/pkg/cargo`), **NuGet v3** (`/pkg/nuget`), **Composer v2** (`/pkg/composer`), **Maven 2** (`/pkg/maven`), **RubyGems** (`/pkg/rubygems`), **Generic binary releases** (`/pkg/generic`), and **Debian/Ubuntu APT** (`/pkg/apt`, binary `.deb` + `deb-src` source packages with pure-Go OpenPGP signing), with local hosting and optional pull-through caching
- **Batteries included**: OCI pull-through caches (`upstreams`) and Cairn's package-aware web UI layered seamlessly in front of [`ociui`](https://github.com/ohseeeye/oci) (enabled with management actions by default)

### Need something else?

Cairn is intentionally opinionated and does not try to support every backend or
auth protocol (no external metadata database like Postgres, no OIDC/token
server, no plugin system). If you need custom storage, bespoke authorization
rules, or different middleware, wire
[`ohseeeye/oci`](https://github.com/ohseeeye/oci) directly in Go — the
components (`ociserver`, `ocisqlite`, `ocis3`, `ocimem`, `ocimiddleware`,
`ociui`, `ociauth`) are small and straightforward to compose.

## Run locally

From the repository root, using Go 1.27 or newer:

```sh
# Zero-config: SQLite in ./data, web UI enabled, HTTP on 127.0.0.1:5000
go run .

# Ephemeral in-memory registry:
go run . -storage memory

# With a YAML configuration file:
go run . -config examples/cairn.yaml
```

You can also invoke subcommands explicitly:

```sh
cairn serve -config cairn.yaml
cairn validate -config cairn.yaml
cairn hash-password
cairn generate-token
cairn generate-apt-key
```

Verify the server:

```sh
curl http://127.0.0.1:5000/v2/
# {}
```

The SQLite backend creates its data directory containing `metadata.db`, blobs,
and upload sessions; preserve the entire directory. Memory storage needs no
files.

SIGINT and SIGTERM stop accepting new connections and wait up to
`shutdown_timeout` (default `30s`) for active requests to finish before closing
storage. For reliable signal delivery outside development, build and run the
binary directly:

```sh
go build -o bin/cairn .
./bin/cairn -data ./data
```

## Docker

A single static `FROM scratch` image (`ohseeeye/cairn`) supports every mode:

```sh
docker build -t ohseeeye/cairn:dev .

# Persistent SQLite registry with web UI on localhost:5000
docker volume create cairn-data
docker run --rm --name cairn --stop-timeout 35 \
  -p 127.0.0.1:5000:5000 -v cairn-data:/data \
  ohseeeye/cairn:dev

# Ephemeral in-memory registry
docker run --rm --name cairn --stop-timeout 35 \
  -p 127.0.0.1:5000:5000 \
  ohseeeye/cairn:dev -listen 0.0.0.0:5000 -storage memory
```

The image runs as UID/GID `65532:65532`. Named volumes inherit the image's
writable `/data` permissions; bind mounts must be writable by UID `65532`.
Default `CMD` is `-listen 0.0.0.0:5000 -data /data`. When passing `-config`,
Docker replaces `CMD`, so configure `server.http.listen` / `storage.sqlite.dir`
in YAML (or pass the flags you want alongside `-config`). Docker's
`--stop-timeout` should exceed `shutdown_timeout` so active transfers can drain.

## Configuration

Pass `-config /path/to/cairn.yaml`. Explicit CLI flags override YAML values;
YAML values override defaults. The configuration is read once at startup —
restart the process to apply changes or rotated secrets. Unknown fields and
multi-document YAML files fail startup.

See [`examples/cairn.yaml`](examples/cairn.yaml),
[`examples/s3.yaml`](examples/s3.yaml), and
[`examples/tailscale-compose/`](examples/tailscale-compose/) for full annotated examples.

### Storage (`storage`)

Configure at most one of `sqlite`, `s3`, or `memory` (omitting `storage`
defaults to `sqlite` at `./data`):

```yaml
storage:
  sqlite:
    dir: /data
  gc:                    # optional; enabled by default on SQLite
    enabled: true
    interval: 1h         # cadence between background sweeps
    grace_period: 1h     # protects in-flight uploads and recently pushed manifests
  # or:
  # memory: {}
  # or:
  # s3:
  #   bucket: my-cairn-registry
  #   region: us-east-1
```

#### S3-compatible object storage (`storage.s3`)

Stores blobs, manifests, tags, tag history, referrers, and resumable upload
sessions directly in S3 using `ocis3` and `pail-go` — no local disk state or
external metadata database required, making it suitable for stateless,
multi-instance deployments:

```yaml
storage:
  s3:
    bucket: my-cairn-registry
    prefix: cairn                 # optional; ocis3 adds v1/ beneath it
    region: us-east-1             # falls back to AWS_REGION / AWS_DEFAULT_REGION for aws auth
    # endpoint: https://...       # defaults to AWS S3 (aws auth) or GCS XML API (gcs auth)
    # path_style: false           # true for MinIO, pgsty/silo, SeaweedFS, or pail -dev
    # part_size: 8MiB             # 5MiB to 64MiB (default: 8MiB)
    # concurrency: 4              # parallel multipart part uploads
    # redirect_ttl: 5m            # presigned GET redirects (0s disables; clients must reach S3)
    auth:                         # optional; defaults to aws
      aws: {}                     # DefaultAWS chain (env, ECS/EKS Pod Identity, IRSA, IMDSv2) + optional role_arn
      # static:
      #   access_key_id: AKIAEXAMPLE
      #   secret_access_key_file: /run/secrets/s3-secret-key
      #   session_token_file: /run/secrets/s3-session-token
      # gcs:
      #   service_account: default
      # none: {}
```

Create the bucket before starting Cairn. The object store must support
conditional PUTs (`If-Match` / `If-None-Match`), conditional multipart
completion, range GETs, and strongly consistent reads/listing. Relative secret
file paths (`secret_access_key_file`, `session_token_file`) resolve beside the
YAML file.

When running multiple Cairn instances against `storage.s3` with `auth.basic`
and the web UI enabled, set `ui.session_secret_file` to a shared 32-byte key
file so HMAC-signed login cookies verify across every replica (without it, each
S3 instance generates an ephemeral secret and requires sticky sessions). `/v2`
OCI requests are stateless.

### Server (`server`)

Configures the HTTP listener and graceful shutdown timeout (omitting `server`
defaults to `127.0.0.1:5000` with a `30s` shutdown timeout):

```yaml
server:
  shutdown_timeout: 30s
  # external_url: https://cairn.example.com # optional; used for package download URLs behind a proxy
  http:
    listen: 0.0.0.0:5000
```

Cairn intentionally serves plain HTTP and leaves TLS termination, custom
domains, and private network overlays (such as Caddy, nginx, or Tailscale Serve
/ a Tailscale sidecar) to the reverse proxy or network layer in front of it.

### Authentication & Authorization (`auth`)

Omit `auth` to leave the registry open to anyone who can reach its listener, or
configure any combination of `auth.basic`, `auth.tokens`, `auth.proxy`, and
optional `auth.anonymous` rules:

```yaml
auth:
  basic:
    realm: cairn # optional; defaults to "cairn"
    htpasswd_file: /run/secrets/htpasswd
    users:
      - username: alice
        password_hash: "$argon2id$v=19$m=65536,t=3,p=4$..."
        # omitting permissions grants full access
      - username: ci-reader
        password_hash: "$2y$10$..."
        permissions:
          - match: ["**"]
            actions: ["pull"]
  tokens:
    - name: release-bot
      token_hash: "$sha256$..."
      permissions:
        - match: ["acme/**", "**/cargo", "**/nuget", "**/pypi"]
          actions: ["pull", "push", "delete"]
  proxy:
    user_header: Tailscale-User-Login
    trusted_cidrs: ["127.0.0.1/32", "::1/128"]
    users:
      - username: alice@example.com
      - username: bob@example.com
        permissions:
          - match: ["acme/**"]
            actions: ["pull", "push"]
          - match: ["**"]
            actions: ["pull"]
    # Optional fallback for authenticated proxy users not listed above:
    # default_permissions:
    #   - match: ["**"]
    #     actions: ["pull"]
  anonymous:
    permissions:
      - match: ["public/**"]
        actions: ["pull"]
      - labels:
          visibility: public
        actions: ["pull"]
```

Generate password hashes and API tokens with the built-in subcommands:

```sh
cairn hash-password                 # interactive prompt -> argon2id hash
cairn hash-password -algo bcrypt    # outputs bcrypt hash ($2a$...)
cairn generate-token                # outputs a random cairn_... token + $sha256$ hash
```

- **Unified repository scoping & label-based ABAC:** every OCI image, Git repository, and non-OCI package maps to an OCI repository name (`acme/app`, `acme/app/git`, `acme/sdk/npm`, `acme-py/pypi`, `acme-hello/cargo`, `acme.hello/nuget`, `example.com/acme/hello/go`, `main/apt`), so the same `permissions` rules (`match:` globs and/or `labels:` key/value selectors such as `visibility: public` or `project: cairn` with `pull`, `push`, `delete`) govern `/v2/`, `/git/`, `/pkg/*`, and the Web UI. Full-access admins can toggle `Public`/`Private` and edit repository labels live in the UI (persisted in SQLite `repo_labels` or a reserved `cairn-internal/labels` CAS manifest on S3). Pull-through caches share combined storage (deduplicating blobs across cached base images and hosted artifacts) and are automatically stamped `origin=cached` + `upstream=<name>` so they appear with `All / Hosted / Cached` filter pills in the UI while never overwriting hosted repositories.
- **Trusted reverse-proxy auth (`auth.proxy`):** trusts `user_header` (such as `Tailscale-User-Login`, `Remote-User`, or `X-Forwarded-User`) **only** when the immediate peer IP in `RemoteAddr` matches `trusted_cidrs`. Explicit `Authorization` or `X-NuGet-ApiKey` credentials always take strict precedence over `auth.proxy` (and invalid explicit credentials never fall back to proxy or anonymous), allowing passwordless human access over Tailscale/Caddy alongside scoped machine `auth.tokens` or `auth.basic` accounts. See [`examples/tailscale-compose/`](examples/tailscale-compose/) for a ready-to-run Tailscale + Caddy DNS-01 Docker Compose stack.
- **Native package-client credentials:** API tokens work directly with `Authorization: Bearer <token>` (npm `_authToken`, Docker/OCI, `curl`), raw `Authorization: <token>` (`cargo publish` / `CARGO_REGISTRIES_CAIRN_TOKEN`), `X-NuGet-ApiKey: <token>` (`dotnet nuget push --api-key`), and Basic `__token__:<token>` (`twine` / `uv publish`).
- **Password & token hash formats:** user passwords support `argon2id` (`$argon2id$...`) and `bcrypt` (`$2a$`, `$2b$`, `$2y$`, compatible with `htpasswd -nbB`); API tokens additionally support `$sha256$<hex>` (output by `cairn generate-token`). Relative `htpasswd_file` paths resolve beside the YAML file. Empty `auth: {}`, missing or empty `htpasswd_file`, or duplicate usernames/token names fail startup.

### Web UI (`ui`)

Cairn serves a unified, package-aware forge web interface at `/` alongside
`/v2`, `/git`, and `/pkg/*`, enabled with permission-scoped management actions
on by default:

- **`/`** — Unified catalog across OCI images, Git repositories, and Go, npm, PyPI, Cargo, NuGet, and APT packages with search and ecosystem filter pills
- **`/git/<repo>`** — Full OCI-backed Git code browser (`/-/tree`, `/-/blob` with pure-Go Chroma syntax highlighting & linkable line numbers, safe GFM Markdown + Mermaid rendering, sandboxed `/-/raw`, commit history, unified commit diffs, branch/tag switcher, `.tar.gz`/`.zip` source archives, and **"Inspect OCI Artifact →"**)
- **`/packages/<ecosystem>/<repo>`** — Package detail pages with `go.mod`, Maven POM, and RubyGems dependency summaries, version tables (dist-tags, yanked/unlisted/snapshot/platform badges, wheels/sdists), interactive archive file browser (`/-/files/<version>/...` with Chroma syntax highlighting across Go `.zip`, npm `.tgz`, PyPI `.whl`/sdist, Cargo `.crate`, NuGet `.nupkg`, Composer `.zip`, Maven `.jar`/`.war`/`.aar`, and RubyGems `.gem` `data.tar.gz`), copyable client snippets, and rendered READMEs
- **`/_oci`, `/_oci/<repo>/tags/list`, `/_oci/<repo>:<tag>`, `/_oci/<repo>@<digest>`** — Native Cairn-styled OCI Explorer for inspecting container images, multi-arch indexes, image configs, annotations, referrers, and tar/gzip/zstd layer filesystems (`/_oci/<repo>/-/layer/<digest>`), with inline CSRF-protected Manage actions (`+ Add Tag`, `Delete Tag`, `Delete Manifest`)
- **`/status`** — Read-only overview of storage backend, auth mode, enabled ecosystems, configured upstreams, and operational probes (`/healthz`, `/readyz`)

```yaml
ui:
  enabled: true
  allow_manage: true
  session_ttl: 24h
```

Use `-ui=false` to disable the web UI or `-ui-allow-manage=false` for read-only
browsing.

### Pull-through caches (`upstreams`)

Entries are checked in order; the first match wins. Globs match the full
repository name using Go's [`path.Match`](https://pkg.go.dev/path#Match) syntax
plus `**` and a trailing `/**` for subtrees. Unmatched repositories stay in
local storage.

```yaml
upstreams:
  - name: company
    match: ["company/**"]
    host: ghcr.io
    username: registry-reader
    password_file: /run/secrets/ghcr-password

  - name: dockerhub
    match: ["library/**"]
    host: registry-1.docker.io
```

Cache routes are read-only to downstream clients (`ocimiddleware.ReadOnly`) and
share combined local storage (SQLite, S3, or memory) using sparse-capable cache
views with `origin=cached`, `upstream=<name>`, and `upstream_id=<hash>` labels
for deduplicated blobs and strict isolation from hosted repositories. Relative
`password_file` paths resolve beside the YAML file.

Optional per-upstream fields:

| Field | Default | Behavior |
| --- | --- | --- |
| `insecure` | `false` | Use plain HTTP for the upstream (useful for local testing) |
| `cache_tags` | `false` | Cache tag assignments indefinitely |
| `fallback_tags_on_error` | `false` | Fall back to saved tag assignments on upstream network errors |

### Proactive OCI Mirroring (`mirrors.oci`)

When you want to **disable generic pull-through** and proactively mirror only
specific upstream images and tags into local storage on a schedule, configure
`mirrors.oci`:

```yaml
mirrors:
  oci:
    - name: dockerhub-bases
      host: registry-1.docker.io
      interval: 6h                 # default: 6h
      concurrency: 4               # default: 4
      include_referrers: false     # also mirror cosign signatures / SBOMs
      repos:
        - src: library/alpine
          dst: library/alpine      # optional rename (defaults to src)
          tags: ["3.21", "latest"] # exact tags or globs like "3.2*" (empty = all tags)
          exclude_tags: ["*-rc*"]
          prune: false             # remove local tags no longer matching upstream
```

Each sync checks upstream tag digests via `HEAD` first and skips unchanged tags
with zero blob transfers. Mirrored destinations take precedence over broader
pull-through `upstreams` rules (so `src: library/alpine` keeps its original name
even alongside `match: ["library/**"]`). Mirrored repositories are stamped
`origin=mirrored` and `upstream=<name>` (shown with a `mirrored` badge in the UI
and live sync stats on `/status`), are read-only to external pushes, and refuse
to overwrite existing hosted repositories. When a floating tag updates or
`prune: true` removes an old tag, Cairn's background GC reclaims the superseded
layers automatically.

### Package registries (`packages`)

Cairn hosts non-OCI package ecosystems directly on its OCI storage under
`/pkg/<ecosystem>/`, storing each package as a standard OCI 1.1 artifact in a
repository suffixed with its ecosystem (`<module>/go`, `<pkg>/npm`,
`<scope>/<pkg>/npm`, `<project>/pypi`, `<crate>/cargo`, `<id>/nuget`). Packages
are browsable in `ociui` and pullable with standard OCI tools while remaining
isolated from container image tags.

**Go** (`/pkg/go`), **npm** (`/pkg/npm`), **PyPI** (`/pkg/pypi`), **Cargo**
(`/pkg/cargo`), and **NuGet v3** (`/pkg/nuget`) are enabled by default and can
optionally pull through and cache from upstream registries:

```yaml
packages:
  go:
    enabled: true
    upstreams:
      - name: golang
        url: https://proxy.golang.org
        match: ["**"]
        exclude: ["example.com/private/**"] # prevent private prefixes from leaking upstream
        index_ttl: 5m                       # TTL for @v/list and @latest
        fallback_on_error: true             # serve stale list/latest on upstream network errors

  npm:
    enabled: true
    upstreams:
      - name: npmjs
        url: https://registry.npmjs.org
        match: ["**"]
        exclude: ["@mycorp/**"]
        index_ttl: 5m                       # TTL for packuments
        fallback_on_error: true

  pypi:
    enabled: true
    upstreams:
      - name: pypi
        url: https://pypi.org/simple
        match: ["**"]
        exclude: ["mycorp-*"]
        index_ttl: 5m                       # TTL for simple project indexes
        fallback_on_error: true

  cargo:
    enabled: true
    upstreams:
      - name: cratesio
        url: https://index.crates.io
        match: ["**"]
        exclude: ["mycorp-*"]
        index_ttl: 5m                       # TTL for sparse index files
        fallback_on_error: true

  nuget:
    enabled: true
    upstreams:
      - name: nugetorg
        url: https://api.nuget.org/v3/index.json
        match: ["**"]
        exclude: ["MyCorp.*"]
        index_ttl: 5m                       # TTL for version listings
        fallback_on_error: true

  composer:
    enabled: true
    upstreams:
      - name: packagist
        url: https://repo.packagist.org
        match: ["**"]
        exclude: ["mycorp/**"]
        index_ttl: 5m                       # TTL for p2 metadata
        fallback_on_error: true

  maven:
    enabled: true
    upstreams:
      - name: central
        url: https://repo1.maven.org/maven2
        match: ["**"]
        exclude: ["com.mycorp/**"]
        index_ttl: 5m                       # TTL for maven-metadata.xml
        fallback_on_error: true

  rubygems:
    enabled: true
    upstreams:
      - name: rubygems
        url: https://rubygems.org
        match: ["**"]
        exclude: ["mycorp-*"]
        index_ttl: 5m                       # TTL for Compact Index /info and /versions
        fallback_on_error: true
```

Reads are **local-first**: locally published packages always take precedence
over upstreams, and `exclude` patterns prevent private namespaces from ever
querying public upstreams. Immutable version artifacts (`.zip`/`.mod`/`.info`,
`.tgz`, `.whl`/`.tar.gz`, `.crate`, `.nupkg`/`.nuspec`) are cached in dedicated
per-upstream OCI caches (`<data>/caches/pkg-<ecosystem>-<name>-<hash>/` for
SQLite; `<prefix>/caches/...` for S3) with singleflight request deduplication.

#### Go modules (`/pkg/go`)

- **Endpoints:** `PUT /pkg/go/upload` (module `.zip`), `GET /pkg/go/<module>/@v/list`, `/@latest`, `/@v/<version>.{info,mod,zip}`
- **Client usage:**

```sh
# Publish a Go module zip
curl -X PUT --data-binary @v1.0.0.zip http://127.0.0.1:5000/pkg/go/upload

# Fetch modules through Cairn
GOPROXY=http://127.0.0.1:5000/pkg/go go list -m -versions example.com/acme/lib
```

#### npm (`/pkg/npm`)

- **Endpoints:** `PUT /pkg/npm/<pkg>` (`npm publish`), `GET /pkg/npm/<pkg>` (full and `application/vnd.npm.install-v1+json` abbreviated packuments), `GET /pkg/npm/<pkg>/-/<file>.tgz`, `GET`/`PUT`/`DELETE /pkg/npm/-/package/<pkg>/dist-tags[/:tag]`, `GET /pkg/npm/-/v1/search`
- **Client usage:**

```sh
# Configure npm to use Cairn
npm config set registry http://127.0.0.1:5000/pkg/npm/

# Publish or install packages (unscoped or @scope/pkg)
npm publish
npm install @acme/sdk
```

#### PyPI (`/pkg/pypi`)

- **Endpoints:** `POST /pkg/pypi/` (and `/pkg/pypi/legacy/`) for `twine upload` / `uv publish`, `GET /pkg/pypi/simple/` and `/pkg/pypi/simple/<project>/` (PEP 503 HTML + PEP 691 JSON content negotiation), `GET /pkg/pypi/packages/<project>/<file>`
- **OCI layout:** `<normalized-project>/pypi:<version>` holds a multi-layer OCI manifest with all sdists and wheels uploaded for that release; `<normalized-project>/pypi:_index` maintains the project file index
- **Client usage:**

```sh
# Publish distributions (sdists and wheels) with twine or uv
twine upload --repository-url http://127.0.0.1:5000/pkg/pypi/ dist/*
uv publish --publish-url http://127.0.0.1:5000/pkg/pypi/

# Install packages with pip or uv
pip install --index-url http://127.0.0.1:5000/pkg/pypi/simple/ acme-sdk
uv pip install --default-index http://127.0.0.1:5000/pkg/pypi/simple/ acme-sdk
```

#### Cargo (`/pkg/cargo`)

- **Endpoints:** `GET /pkg/cargo/index/config.json`, `GET /pkg/cargo/index/<prefix>/<crate>` (sparse index NDJSON with `ETag` / `304`), `PUT /pkg/cargo/api/v1/crates/new` (`cargo publish`), `GET /pkg/cargo/api/v1/crates/<crate>/<vers>/download`, `DELETE .../yank`, `PUT .../unyank`, `GET /pkg/cargo/api/v1/crates` (`cargo search`)
- **OCI layout:** `<normalized-crate>/cargo:<version>` stores the `.crate` archive layer + metadata config; `_index` maintains the crate's sparse index entries
- **Client usage:**

```toml
# .cargo/config.toml
[registry]
global-credential-providers = ["cargo:token"] # required when Cairn auth is enabled

[registries.cairn]
index = "sparse+http://127.0.0.1:5000/pkg/cargo/index/"
```

```sh
CARGO_REGISTRIES_CAIRN_TOKEN="$TOKEN" cargo publish --registry cairn
cargo search --registry cairn acme
```

#### NuGet v3 (`/pkg/nuget`)

- **Endpoints:** `GET /pkg/nuget/v3/index.json` (service index), `PUT /pkg/nuget/api/v2/package` (`dotnet nuget push`, multipart or raw `.nupkg`), `DELETE /pkg/nuget/api/v2/package/<id>/<version>` (unlist), `GET /pkg/nuget/v3-flatcontainer/...` (`PackageBaseAddress/3.0.0`), `GET /pkg/nuget/v3/registration/...` (`RegistrationsBaseUrl/3.6.0`), `GET /pkg/nuget/v3/query` (`SearchQueryService/3.5.0`)
- **OCI layout:** `<lower-id>/nuget:<lower-version>` stores both the `.nupkg` and extracted `.nuspec` layers + parsed metadata config; `_index` maintains the package index
- **Client usage:**

```sh
dotnet nuget add source http://127.0.0.1:5000/pkg/nuget/v3/index.json --name cairn
dotnet nuget push Acme.Sdk.1.0.0.nupkg --source cairn
dotnet add package Acme.Sdk --source cairn
```

#### Maven 2 (`/pkg/maven`)

- **Endpoints:** `GET`/`HEAD`/`PUT /pkg/maven/<group>/<artifact>/<ver>/<file>[.md5|.sha1|.sha256|.sha512]`, `GET`/`HEAD`/`PUT /pkg/maven/<group>/<artifact>/maven-metadata.xml[.<algo>]`, `GET`/`HEAD`/`PUT /pkg/maven/<group>/<artifact>/<ver>-SNAPSHOT/maven-metadata.xml[.<algo>]`, `DELETE /pkg/maven/<group>/<artifact>/<ver>[/<file>]`
- **OCI layout:** `<groupId>/<artifactId>/maven:<version>` stores all uploaded/cached files (`.jar`, `.pom`, `-sources.jar`, `.war`, `.aar`, `.module`, `.asc`) as OCI layers; `_index` maintains versions, hashes, and parsed `.pom` metadata while MD5/SHA-1/SHA-256/SHA-512 checksums and `maven-metadata.xml` are verified and served dynamically without sidecar blobs.
- **Client usage:**

```xml
<!-- pom.xml -->
<repository>
  <id>cairn</id>
  <url>http://127.0.0.1:5000/pkg/maven</url>
</repository>
```

```kotlin
// build.gradle.kts
repositories {
    maven { url = uri("http://127.0.0.1:5000/pkg/maven") }
}
```

#### RubyGems (`/pkg/rubygems`)

- **Endpoints:** `POST /pkg/rubygems/api/v1/gems` (`gem push`), `DELETE /pkg/rubygems/api/v1/gems/yank` (`gem yank`), `GET /pkg/rubygems/{names,versions,info/<gem>}` (Bundler Compact Index with `ETag` + `Range` support), `GET /pkg/rubygems/gems/<file>.gem`, `GET /pkg/rubygems/api/v1/{gems,versions}/<gem>.json`, and `GET /pkg/rubygems/{specs,latest_specs,prerelease_specs}.4.8.gz` (Ruby Marshal 4.8)
- **OCI layout:** `<gem>/rubygems:<version>[-<platform>]` stores the `.gem` layer + parsed gemspec config; `_index` maintains versions, runtime dependencies, checksums, and yanked state.
- **Client usage:**

```sh
# Push a gem (raw Cairn API token via GEM_HOST_API_KEY)
GEM_HOST_API_KEY="$TOKEN" gem push --host http://127.0.0.1:5000/pkg/rubygems acme-hello-1.0.0.gem

# Use as a Bundler mirror or Gemfile source
bundle config mirror.https://rubygems.org http://127.0.0.1:5000/pkg/rubygems
```

#### Generic Packages / Binary Releases (`/pkg/generic`)

- **Endpoints:** `PUT /pkg/generic/<pkg...>/<ver>/<filename>` (streaming upload up to 2 GiB with `X-Cairn-Description`), `PUT /pkg/generic/<pkg...>/<ver>/_notes` (Markdown release notes), `GET`/`HEAD /pkg/generic/<pkg...>/<ver|latest>/<filename>` (with S3 presigned redirects), dynamic `<filename>.sha256` / `<filename>.sha512` / `SHA256SUMS`, `GET /pkg/generic/<pkg...>/versions.json`, and `DELETE /pkg/generic/<pkg...>/<ver>[/<filename>]`
- **OCI layout:** `<pkg...>/generic:<ver>` stores all uploaded binaries/assets as OCI layers; `_index` maintains versions, SHA-256/SHA-512 checksums, and release notes. Auto-links to companion `/git/<pkg...>` repos when present.
- **Client usage:**

```sh
# Upload binaries and optional Markdown release notes
curl -H "Authorization: Bearer $TOKEN" -T dist/cairn-linux-amd64 \
  http://127.0.0.1:5000/pkg/generic/ohseeeye/cairn/v1.0.0/cairn-linux-amd64
curl -H "Authorization: Bearer $TOKEN" -X PUT --data-binary @RELEASE_NOTES.md \
  http://127.0.0.1:5000/pkg/generic/ohseeeye/cairn/v1.0.0/_notes

# Download latest binary + verify SHA256SUMS
curl -fSLO http://127.0.0.1:5000/pkg/generic/ohseeeye/cairn/latest/cairn-linux-amd64
curl -fsSL http://127.0.0.1:5000/pkg/generic/ohseeeye/cairn/latest/SHA256SUMS | sha256sum -c -
```

#### Debian / Ubuntu APT (`/pkg/apt`)

- **Endpoints:** `GET /pkg/apt/key.gpg` (public signing key), `GET /pkg/apt/dists/<dist>/{InRelease,Release,Release.gpg}`, `GET /pkg/apt/dists/<dist>/<comp>/binary-<arch>/Packages{,.gz}`, `GET /pkg/apt/dists/<dist>/<comp>/source/Sources{,.gz}`, `GET /pkg/apt/pool/<comp>/<prefix>/<pkg>/<file>`, `PUT`/`POST /pkg/apt/pool/<dist>/<comp>` (`.deb` upload), `POST /pkg/apt/source/<dist>/<comp>` (multipart `.dsc` + tarballs), `PUT /pkg/apt/source/<dist>/<comp>/<file>` (staged source upload, tarballs then `.dsc`), `DELETE /pkg/apt/{pool,source}/...`
- **OCI layout:** `<pkg>/apt:<ver>-<arch>` stores binary `.deb` layers; `<pkg>/apt:<ver>-source` stores multi-layer `.dsc` + source tarballs (deduplicating `.orig.tar.*` across Debian revisions); `dists/<dist>/apt:_index` maintains CAS-updated pre-built `Packages`, `Sources`, and OpenPGP-signed `InRelease` / `Release.gpg` blobs.
- **Signing key:** On SQLite, Cairn auto-generates and persists `<data>/apt-signing-key.asc` if `packages.apt.signing_key_file` is unset. For multi-node deployments (e.g. `storage.s3`), generate a shared key with `cairn generate-apt-key -out apt-signing-key.asc` and mount it via `packages.apt.signing_key_file`.
- **Client usage:**

```sh
# Upload a binary .deb or source package (.dsc + tarballs)
curl -X PUT --data-binary @acme-hello_1.0.0-1_amd64.deb http://127.0.0.1:5000/pkg/apt/pool/bookworm/main
curl -F dsc=@acme-hello_1.0.0-1.dsc -F tar=@acme-hello_1.0.0-1.tar.gz http://127.0.0.1:5000/pkg/apt/source/bookworm/main

# Configure APT client (add /etc/apt/auth.conf.d/cairn.conf when auth is enabled)
curl -fsSL https://cairn.example.com/pkg/apt/key.gpg -o /etc/apt/keyrings/cairn.asc
cat <<EOF > /etc/apt/sources.list.d/cairn.sources
Types: deb deb-src
URIs: https://cairn.example.com/pkg/apt
Suites: bookworm
Components: main
Signed-By: /etc/apt/keyrings/cairn.asc
EOF
apt-get update && apt-get install acme-hello
apt-get source acme-hello
```

#### Git Smart HTTP (`/git`)

- **Endpoints:** `GET /git/<repo>[.git]/info/refs?service=git-upload-pack|git-receive-pack`, `POST /git/<repo>[.git]/git-upload-pack` (Protocol v2 `ls-refs`/`fetch`/`bundle-uri` + Protocol v1 fallback + `--depth` shallow clones), `POST /git/<repo>[.git]/git-receive-pack` (`report-status`, `delete-refs`, `atomic`, `side-band-64k`, thin-pack resolution), `GET /git/<repo>[.git]/bundle/<digest>` (pre-built Git v2 bundle download with S3 presigned redirects on `storage.s3`)
- **OCI layout:** `<repo>/git:_refs` references self-contained `.pack`, `.idx`, and L2 `.bundle` blob layers updated atomically via OCI CAS (`If-Match`) with LSM-tree tiered compaction (`L0 → L1 → L2`) — safe across multiple stateless nodes on SQLite or S3 without NFS or distributed locks. Disable with `packages.git.enabled: false`.
- **Client usage:**

```sh
git clone http://127.0.0.1:5000/git/acme/app.git
git remote add origin http://127.0.0.1:5000/git/acme/app.git
git push -u origin main
```

Optional per-upstream fields under `packages.<ecosystem>.upstreams`:

| Field | Default | Behavior |
| --- | --- | --- |
| `match` | `["**"]` | Package name globs routed to this upstream |
| `exclude` | `[]` | Package name globs kept strictly local (never forwarded upstream) |
| `username` / `password_file` | *(unset)* | Optional HTTP Basic credentials for the upstream |
| `token_file` | *(unset)* | Optional Bearer token file (mutually exclusive with Basic) |
| `index_ttl` | `0s` | How long mutable listings/packuments stay fresh before revalidating |
| `fallback_on_error` | `false` | Serve stale cached listings/packuments on upstream network errors |

## CI and releases

- **Pull requests (`.github/workflows/ci.yml`)**: runs `go test -race -count=1 ./...`, `gofmt`, `go vet ./...`, and `go build .`.
- **Merge to `main` (`.github/workflows/release.yml`)**: automatically bumps and pushes the next semver tag (`vX.Y.Z` — patch by default, `minor` or `major` via PR label, or skip with `no-release`/`skip-release`), then builds and pushes the multi-arch (`linux/amd64`, `linux/arm64`) image to Docker Hub (`ohseeeye/cairn:X.Y.Z`, `ohseeeye/cairn:X.Y`, and `ohseeeye/cairn:latest`) using **OpenID Connect (OIDC)** via `docker/login-action@v4`.

To configure OIDC publishing:

1. In **Docker Home**, navigate to the `ohseeeye` organization → **Identity & auth** → **OIDC connections** and add a ruleset matching `repo:ohseeeye/cairn:ref:refs/heads/main` (or the immutable `@<id>` form if prompted) with `read` and `write` access to `ohseeeye/cairn`.
2. In this GitHub repository's (or `ohseeeye` org's) **Settings → Secrets and variables → Actions → Variables**, add:
   - `DOCKERHUB_OIDC_CONNECTIONID`: the Connection ID from Docker Home.
   - `DOCKERHUB_ORGANIZATION` *(optional)*: defaults to `ohseeeye` if omitted.

## Development

```sh
go test -race -count=1 ./...
go vet ./...

# Repeatable Docker-based real-CLI E2E suite (go, npm, pip/twine, cargo, dotnet, OCI):
./scripts/e2e/run.sh            # open + scoped-auth suites
./scripts/e2e/run.sh --mode all # also tests live pull-through against public upstreams
```

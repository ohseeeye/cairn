<p align="center">
  <img src="./assets/logo.svg" alt="cairn logo" width="96" height="96">
</p>

<h1 align="center">cairn</h1>

<p align="center">
  <strong>An opinionated, single-binary OCI container registry built on <a href="https://github.com/ohseeeye/oci"><code>ohseeeye/oci</code></a>.</strong>
</p>

---

Cairn targets the common self-hosted case — personal, homelab, CI, and
small-team registries — with a small, strictly validated YAML configuration:

- **Storage**: `sqlite` (persistent single directory, default), `s3` (stateless S3-compatible object store via `ocis3` / `pail-go`), or `memory` (ephemeral)
- **Transport**: plain `http` (default `127.0.0.1:5000`; put a reverse proxy in front for public TLS) or `tailscale` (tailnet-only via `tsnet`, automatic HTTPS on `:443`)
- **Auth**: none (default), `auth.basic` (`argon2id` / `bcrypt` hashes or `htpasswd` file), or `auth.tailscale` (Tailscale ACL capability grants via `WhoIs`)
- **Batteries included**: read-only pull-through caches (`upstreams`) and the embedded [`ociui`](https://github.com/ohseeeye/oci) web browser (enabled with management actions by default)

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
[`examples/tailscale.yaml`](examples/tailscale.yaml) for full annotated examples.

### Storage (`storage`)

Configure at most one of `sqlite`, `s3`, or `memory` (omitting `storage`
defaults to `sqlite` at `./data`):

```yaml
storage:
  sqlite:
    dir: /data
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
and the web UI enabled, note that `ociui` login sessions are currently stored
in memory per instance — configure sticky sessions on your load balancer or
disable the UI (`ui.enabled: false`). `/v2` OCI requests are stateless.

### Tailscale (`tailscale`)

Configure top-level `tailscale` whenever `server.tailscale` or `sync` is enabled.
Cairn starts a single shared `tsnet` node per process so client serving and
Primary/Edge syncing reuse the same tailnet identity:

```yaml
tailscale:
  hostname: cairn
  state_dir: /data/tsnet          # default: <sqlite.dir>/tsnet, or ./tsnet for memory/s3
  auth_key_file: /run/secrets/ts-authkey
  # control_url: https://headscale.example.com
  # ephemeral: false
```

Auth key precedence: `tailscale.auth_key_file` (relative paths resolve beside
the YAML file) → `TS_AUTHKEY` environment variable → interactive login (on
first run, `tsnet` logs an authorization URL to approve the node in the
Tailscale admin console). Persist `state_dir` across restarts to keep the
node's tailnet identity and certificates.

### Server (`server`)

Configure at most one of `http` or `tailscale` (omitting `server` defaults to
`http` on `127.0.0.1:5000`). Making them mutually exclusive ensures a
Tailscale-configured server never binds a host TCP port.

```yaml
server:
  shutdown_timeout: 30s
  http:
    listen: 0.0.0.0:5000
```

#### Tailscale mode (`server.tailscale`)

Requires top-level `tailscale`. Serves OCI and UI requests exclusively on your
tailnet via `tsnet`, with automatic Tailscale HTTPS certificates on `:443` by
default:

```yaml
server:
  tailscale:
    tls: true                       # false defaults listen to :80
    listen: ":443"
```

### Authentication (`auth`)

Omit `auth` to leave the registry open to anyone who can reach its listener.
Otherwise configure **one** of `basic` or `tailscale`:

#### HTTP Basic (`auth.basic`)

Works with both `server.http` and `server.tailscale`. Protects all `/v2` OCI
routes with HTTP Basic Auth and gates the web UI behind its `/_login` session
cookie:

```yaml
auth:
  basic:
    realm: cairn # optional; defaults to "cairn"
    htpasswd_file: /run/secrets/htpasswd
    users:
      - username: alice
        password_hash: "$argon2id$v=19$m=65536,t=3,p=4$..."
```

Generate hashes with the built-in subcommand (`argon2id` default, or `bcrypt`):

```sh
cairn hash-password                 # interactive prompt -> argon2id hash
cairn hash-password -algo bcrypt    # outputs bcrypt hash ($2a$...)
```

Supported hash formats: `argon2id` (`$argon2id$...`) and `bcrypt` (`$2a$`,
`$2b$`, `$2y$`, compatible with `htpasswd -nbB`). Relative `htpasswd_file` paths
resolve beside the YAML file. Empty `auth: {}`, missing or empty `htpasswd_file`,
or duplicate usernames fail startup.

#### Tailscale ACL capabilities (`auth.tailscale`)

Requires `server.tailscale`. Enables fail-closed authorization using Tailscale
`WhoIs` peer capabilities on both `/v2` (via `ocimiddleware.AccessCheckerContext`
and `ociserver.WithAuthorizer`) and the web UI (filtering `/v2/_catalog` and UI
views to repositories the peer can pull):

```yaml
auth:
  tailscale:
    capability: ohseeeye.dev/cap/cairn # optional default
```

When `server.tailscale` is configured **without** `auth`, any peer reachable on
your tailnet is allowed (`WhoIs` still verifies peer identity). Adding
`auth.tailscale: {}` switches to fail-closed capability enforcement using grants
in your Tailscale ACL policy (see [`examples/tailscale.yaml`](examples/tailscale.yaml)
for role/action/repository glob examples).

### Web UI (`ui`)

The embedded [`ociui`](https://github.com/ohseeeye/oci) web interface is served
at `/` alongside `/v2`, enabled with tag/manifest management on by default:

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
each upstream uses dedicated sparse-capable cache storage (under
`<data>/caches/<name>-<identity>/` for SQLite; `<prefix>/caches/<name>-<identity>/`
in the same bucket for S3; ephemeral for memory). Relative `password_file`
paths resolve beside the YAML file.

Optional per-upstream fields:

| Field | Default | Behavior |
| --- | --- | --- |
| `insecure` | `false` | Use plain HTTP for the upstream (useful for local testing) |
| `cache_tags` | `false` | Cache tag assignments indefinitely (when `tag_ttl` is unset) |
| `tag_ttl` | `0s` | Cache resolved tag assignments in memory for up to this duration before revalidating upstream |
| `fallback_tags_on_error` | `false` | Fall back to saved tag assignments on upstream network errors |

### Regional Read-Only Sync (`sync`)

Requires top-level `tailscale`. Connects one or more stateless Primary instances
(sharing `storage.s3`, or a single `sqlite` Primary) to regional read-only Edge
caches over a private Tailscale backplane, whether clients connect over
`server.http` or `server.tailscale`:

- **`sync.role: primary`** opens an internal read-only `tsnet` listener (default
  `:9090`, plain HTTP inside WireGuard) gated by Tailscale `WhoIs` requiring a
  `{"role": "edge"}` grant under `sync.tailscale.capability` (default
  `ohseeeye.dev/cap/cairn-sync`). Client auth (`auth.basic` or `auth.tailscale`)
  remains scoped to the client listener.
- **`sync.role: edge`** opens the configured `storage` backend in sparse cache
  mode (`AllowSparseManifests: true`), discovers online Primary peers matching
  `sync.primary.tag` (or targets `sync.primary.host`) over `tsnet`, fails over
  across Primary replicas via `ocimiddleware.Pool`, caches tags for `sync.tag_ttl`,
  and serves strictly read-only `/v2` + UI (`ui.allow_manage` forced `false`).

See [`examples/sync-primary.yaml`](examples/sync-primary.yaml) and
[`examples/sync-edge.yaml`](examples/sync-edge.yaml) for full annotated examples
including the Tailscale ACL policy grants.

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
```

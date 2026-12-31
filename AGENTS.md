# Agent Guidelines for Cairn

Cairn is a single-binary, OCI-backed container registry, multi-ecosystem package registry, Git forge, and CI runner built on `github.com/ohseeeye/oci`.

## Commands

Iterate with targeted tests to keep feedback fast and output small:

```sh
go test ./internal/packages/npm/... -run TestPublish
```

Before committing, run the full CI-equivalent check (never commit with failures):

```sh
task check          # gofmt check + go vet + golangci-lint + CGO_ENABLED=0 build + go test -race -count=1 ./...
```

Other tasks (see `Taskfile.yml`):
- `task fmt` — run `gofmt -w .`
- `task ui:build` — rebuild `web/src/diffs.ts` into `internal/ui/static/*.js.gz` (never hand-edit `internal/ui/static/`)
- `task e2e -- --only git,npm` — Docker-based CLI E2E suites (`scripts/e2e/suites/`)

## Search Hygiene

- Skip `web/node_modules/`, `web/package-lock.json`, and `internal/ui/static/*.js.gz` when searching or grepping.
- Do not read `README.md` or `docs/future-ideas.md` unless updating docs or checking user-facing CLI/config examples.

## Package Map

| Path | Owns | Key Entry Files |
|---|---|---|
| `.` | CLI subcommands (`serve`, `validate`, `version`, `backup`, `hash-password`, `generate-token`, `generate-apt-key`), wiring | `main.go`, `version.go` |
| `internal/config` | Strict YAML config loading & validation (`storage`, `server`, `auth`, `ui`, `upstreams`, `mirrors`, `packages`, `ci`) | `config.go` + per-domain files |
| `internal/server` | HTTP server lifecycle, `/v2/` (`ociserver`), `/readyz`, routing to `/pkg`, `/git`, and UI | `server.go` |
| `internal/auth` | Basic/htpasswd/token auth, SSH keys, repository permission policy, `oci.Registry` scoping | `basic.go`, `policy.go`, `keys.go`, `registry.go` |
| `internal/storage` | Storage interfaces (`CatalogSearch`, `ManifestSearch`, `CIStore`, `PullRequestStore`), OCI CAS, labels, GC, upstream cache | `storage.go`, `labels.go`, `cache.go`, `gc.go`, `pullrequests.go`, `ci.go` |
| `internal/storage/sqlite` | Default persistent SQLite + blob backend (pure-Go `zombiezen.com/go/sqlite`) | `registry.go`, `schema.sql`, `reader.go`, `writer.go` |
| `internal/packages` | `/pkg/<name>` `Router`, `Module` interface, tag encoding, streaming, upstream pull-through helpers | `packages.go`, `upstream.go`, `http.go`, `index.go`, `stream.go` |
| `internal/packages/<eco>` | Individual ecosystems: `apt`, `cargo`, `composer`, `generic`, `gomod`, `maven`, `npm`, `nuget`, `pypi`, `rubygems` | `<eco>.go` (wiring/routing/index), `publish.go`, `read.go`, `upstream.go` (+ `apt/{deb,index,pgp,source_publish,store}.go`) |
| `internal/git` | OCI-backed Git store (`<repo>/git`), Smart Protocol v1/v2, HTTP & SSH transports, merge, revwalk, signatures | `store.go`, `protocol.go`, `http.go`, `ssh.go`, `merge.go`, `revwalk.go` |
| `internal/ci` | Pipeline manager, compose/container executor, artifact publishing, auto-SemVer tagging | `runner.go`, `executor.go`, `compose.go`, `publish.go`, `versioning.go` |
| `internal/mirror` | Scheduled OCI pull-mirror runner | `oci.go` |
| `internal/ui` | Unified forge web UI (`/`, `/packages/...`, `/git/...`, `/_oci/...`, `/_manage/...`, `/profile`, `/status`, `/_login`) | `ui.go`, `templates.go` (`//go:embed templates/`), `catalog.go`, `profile.go`, `git_{browser,tree,commits,manage,prs,prs_actions,ci,diffs}.go`, `oci_{browser,manifest,layer,manage}.go`, `package_detail*.go` |
| `web` | TypeScript bundle for `@pierre/diffs` viewer compiled into `internal/ui/static` | `src/diffs.ts`, `build.mjs` |

## Core Invariants

- **Static pure-Go build**: `CGO_ENABLED=0 go build .` must stay green (no cgo dependencies).
- **OCI-first storage**: Packages and Git repos live in `oci.Registry` so SQLite, S3 (`ocis3`), and memory (`ocimem`) backends all work.
  - Git repos store packs/indexes at `<repo>/git` with a mutable `_refs` manifest updated via OCI CAS (`IfMatch`).
  - Metadata/staging repos under `cairn-internal/` and `cairn-staging/` (`storage.IsInternalRepo` / `storage.IsStagingRepo`) must never be exposed via `/v2`, `/pkg`, `/git`, or catalogs.
  - Features backed by SQLite tables (labels, pull requests, CI runs, user keys) must keep working on S3/memory via the OCI-backed stores in `internal/storage`.
- **Shared auth scoping**: All `/v2`, `/pkg`, `/git`, and UI access must respect `internal/auth` policies (`pull`/`push`/`delete`) and `auth.anonymous` rules.
- **UI security**: All state-changing UI POST routes must be protected by `csrf` (`http.CrossOriginProtection`), permission checks, and `maxUIFormBytes`.
- **Strict config**: Adding a YAML field requires updating `internal/config` validation, tests, and (when user-facing) `examples/cairn.yaml`.

#!/usr/bin/env bash
# Repeatable end-to-end test harness running real package manager CLIs
# (go, npm, pip/twine, cargo, dotnet, composer, maven, rubygems, generic, apt, git)
# and OCI checks inside Docker containers against a live Cairn binary.
#
# Usage:
#   ./scripts/e2e/run.sh                           # open + auth suites
#   ./scripts/e2e/run.sh --mode all                # open + auth + live upstreams
#   ./scripts/e2e/run.sh --mode upstreams          # live upstream pull-through only
#   ./scripts/e2e/run.sh --only cargo,nuget        # subset of ecosystems
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

MODE="default" # default = open + auth; also: open, auth, upstreams, all
ONLY=""
KEEP_ON_FAIL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="$2"; shift 2 ;;
    --only)
      ONLY="$2"; shift 2 ;;
    --upstreams)
      MODE="all"; shift ;;
    --keep-on-fail)
      KEEP_ON_FAIL=1; shift ;;
    -h|--help)
      sed -n '2,12p' "$0"; exit 0 ;;
    *)
      echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

GO_BIN="${GO_BIN:-go}"
ALPINE_IMAGE="${E2E_ALPINE_IMAGE:-alpine:latest}"
GO_IMAGE="${E2E_GO_IMAGE:-golang:latest}"
NODE_IMAGE="${E2E_NODE_IMAGE:-node:22-alpine}"
PYTHON_IMAGE="${E2E_PYTHON_IMAGE:-python:3.13}"
RUST_IMAGE="${E2E_RUST_IMAGE:-rust:1-slim}"
DOTNET_IMAGE="${E2E_DOTNET_IMAGE:-mcr.microsoft.com/dotnet/sdk:8.0}"
COMPOSER_IMAGE="${E2E_COMPOSER_IMAGE:-composer:2}"
RUBY_IMAGE="${E2E_RUBY_IMAGE:-ruby:3.3-slim}"

# Fall back to locally cached alpine tag if alpine:latest isn't present.
if ! docker image inspect "$ALPINE_IMAGE" >/dev/null 2>&1; then
  for alt in localhost:7777/library/alpine:latest localhost:5000/library/alpine:latest; do
    if docker image inspect "$alt" >/dev/null 2>&1; then
      ALPINE_IMAGE="$alt"
      break
    fi
  done
fi

RUN_ID="cairn-e2e-$$"
NET_NAME="${RUN_ID}-net"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/${RUN_ID}.XXXXXX")"
CAIRN_CONTAINERS=()
FAILED=0

cleanup() {
  local rc=$?
  if [[ "$rc" -ne 0 && "$KEEP_ON_FAIL" -eq 1 ]]; then
    echo "Keeping containers/workdir for debugging: $WORK_DIR" >&2
    return
  fi
  for c in "${CAIRN_CONTAINERS[@]}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

should_run() {
  local name="$1"
  [[ -z "$ONLY" ]] && return 0
  [[ ",$ONLY," == *",$name,"* ]]
}

banner() {
  printf '\n==================== %s ====================\n' "$1"
}

wait_for_cairn() {
  local container="$1"
  for _ in $(seq 1 30); do
    if docker logs "$container" 2>&1 | grep -q "cairn listening"; then
      return 0
    fi
    sleep 0.2
  done
  echo "Cairn container $container did not become ready:" >&2
  docker logs "$container" >&2 || true
  return 1
}

start_cairn() {
  local name="$1"
  local cfg_path="$2"
  local data_dir="$3"
  mkdir -p "$data_dir"
  local args=(
    run -d --name "$name" --hostname cairn --network "$NET_NAME"
    --user "$(id -u):$(id -g)"
    -v "$WORK_DIR/cairn:/usr/local/bin/cairn:ro"
    -v "$data_dir:/data"
  )
  local cmd=(/usr/local/bin/cairn serve -listen 0.0.0.0:5000 -data /data)
  if [[ -n "$cfg_path" ]]; then
    args+=(-v "$cfg_path:/etc/cairn.yaml:ro")
    cmd=(/usr/local/bin/cairn serve -config /etc/cairn.yaml)
  fi
  docker "${args[@]}" "$ALPINE_IMAGE" "${cmd[@]}" >/dev/null
  CAIRN_CONTAINERS+=("$name")
  wait_for_cairn "$name"
}

stop_cairn() {
  local name="$1"
  docker rm -f "$name" >/dev/null 2>&1 || true
}

run_suite_container() {
  local label="$1"
  local image="$2"
  local script="$3"
  local env_file="${4:-}"
  echo "--> [$label]"
  local args=(run --rm --network "$NET_NAME" -v "$script:/test.sh:ro")
  if [[ -n "$env_file" ]]; then
    args+=(-v "$env_file:/auth.env:ro")
  fi
  if ! docker "${args[@]}" "$image" sh /test.sh; then
    echo "FAIL: $label" >&2
    FAILED=1
    return 1
  fi
  echo "PASS: $label"
}

banner "Building static Cairn binary"
(
  cd "$REPO_ROOT"
  CGO_ENABLED=0 GOOS=linux GOARCH="$(go env GOARCH 2>/dev/null || echo amd64)" \
    "$GO_BIN" build -trimpath -o "$WORK_DIR/cairn" .
)
chmod +x "$WORK_DIR/cairn"
docker network create "$NET_NAME" >/dev/null

run_open_suite() {
  banner "Suite 1: Open (unauthenticated) push & pull across real CLIs"
  local cname="${RUN_ID}-open"
  start_cairn "$cname" "" "$WORK_DIR/data-open"

  if should_run go;       then run_suite_container "open/go"       "$GO_IMAGE"       "$SCRIPT_DIR/suites/go.sh"; fi
  if should_run npm;      then run_suite_container "open/npm"      "$NODE_IMAGE"     "$SCRIPT_DIR/suites/npm.sh"; fi
  if should_run pypi;     then run_suite_container "open/pypi"     "$PYTHON_IMAGE"   "$SCRIPT_DIR/suites/pypi.sh"; fi
  if should_run cargo;    then run_suite_container "open/cargo"    "$RUST_IMAGE"     "$SCRIPT_DIR/suites/cargo.sh"; fi
  if should_run nuget;    then run_suite_container "open/nuget"    "$DOTNET_IMAGE"   "$SCRIPT_DIR/suites/nuget.sh"; fi
  if should_run composer; then run_suite_container "open/composer" "$COMPOSER_IMAGE" "$SCRIPT_DIR/suites/composer.sh"; fi
  if should_run maven;    then run_suite_container "open/maven"    "$GO_IMAGE"       "$SCRIPT_DIR/suites/maven.sh"; fi
  if should_run rubygems; then run_suite_container "open/rubygems" "$RUBY_IMAGE"     "$SCRIPT_DIR/suites/rubygems.sh"; fi
  if should_run generic;  then run_suite_container "open/generic"  "$GO_IMAGE"       "$SCRIPT_DIR/suites/generic.sh"; fi
  if should_run apt;      then run_suite_container "open/apt"      "$GO_IMAGE"       "$SCRIPT_DIR/suites/apt.sh"; fi
  if should_run git;      then run_suite_container "open/git"      "$GO_IMAGE"       "$SCRIPT_DIR/suites/git.sh"; fi
  if should_run oci;      then run_suite_container "open/oci"      "$GO_IMAGE"       "$SCRIPT_DIR/suites/oci.sh"; fi

  stop_cairn "$cname"
}

run_auth_suite() {
  banner "Suite 2: Scoped auth & API tokens across real CLIs"
  local reader_hash rw_out rw_tok rw_hash ro_out ro_tok ro_hash
  reader_hash="$(printf 'readpass\n' | "$WORK_DIR/cairn" hash-password -algo bcrypt -cost 4)"
  rw_out="$("$WORK_DIR/cairn" generate-token)"
  rw_tok="$(printf '%s\n' "$rw_out" | awk '/^token:/{print $2}')"
  rw_hash="$(printf '%s\n' "$rw_out" | awk '/^token_hash:/{print $2}')"
  ro_out="$("$WORK_DIR/cairn" generate-token)"
  ro_tok="$(printf '%s\n' "$ro_out" | awk '/^token:/{print $2}')"
  ro_hash="$(printf '%s\n' "$ro_out" | awk '/^token_hash:/{print $2}')"

  cat > "$WORK_DIR/auth.env" <<EOF
AUTH_MODE=1
RW_TOK=$rw_tok
RO_TOK=$ro_tok
READER_USER=reader
READER_PASS=readpass
EOF

  cat > "$WORK_DIR/cairn-auth.yaml" <<EOF
version: 1
storage:
  sqlite:
    dir: /data
server:
  http:
    listen: 0.0.0.0:5000
auth:
  basic:
    realm: cairn
    users:
      - username: reader
        password_hash: "$reader_hash"
        permissions:
          - match: ["**"]
            actions: ["pull"]
  tokens:
    - name: release-bot
      token_hash: "$rw_hash"
      permissions:
        - match: ["acme/**", "**/cargo", "**/nuget", "**/pypi", "**/composer", "**/maven", "**/rubygems", "**/generic", "**/apt", "example.com/acme/**"]
          actions: ["pull", "push", "delete"]
    - name: ci-reader
      token_hash: "$ro_hash"
      permissions:
        - match: ["**"]
          actions: ["pull"]
EOF
  "$WORK_DIR/cairn" validate -config "$WORK_DIR/cairn-auth.yaml"

  local cname="${RUN_ID}-auth"
  start_cairn "$cname" "$WORK_DIR/cairn-auth.yaml" "$WORK_DIR/data-auth"

  if should_run go;       then run_suite_container "auth/go"       "$GO_IMAGE"       "$SCRIPT_DIR/suites/go.sh"       "$WORK_DIR/auth.env"; fi
  if should_run npm;      then run_suite_container "auth/npm"      "$NODE_IMAGE"     "$SCRIPT_DIR/suites/npm.sh"      "$WORK_DIR/auth.env"; fi
  if should_run pypi;     then run_suite_container "auth/pypi"     "$PYTHON_IMAGE"   "$SCRIPT_DIR/suites/pypi.sh"     "$WORK_DIR/auth.env"; fi
  if should_run cargo;    then run_suite_container "auth/cargo"    "$RUST_IMAGE"     "$SCRIPT_DIR/suites/cargo.sh"    "$WORK_DIR/auth.env"; fi
  if should_run nuget;    then run_suite_container "auth/nuget"    "$DOTNET_IMAGE"   "$SCRIPT_DIR/suites/nuget.sh"    "$WORK_DIR/auth.env"; fi
  if should_run composer; then run_suite_container "auth/composer" "$COMPOSER_IMAGE" "$SCRIPT_DIR/suites/composer.sh" "$WORK_DIR/auth.env"; fi
  if should_run maven;    then run_suite_container "auth/maven"    "$GO_IMAGE"       "$SCRIPT_DIR/suites/maven.sh"    "$WORK_DIR/auth.env"; fi
  if should_run rubygems; then run_suite_container "auth/rubygems" "$RUBY_IMAGE"     "$SCRIPT_DIR/suites/rubygems.sh" "$WORK_DIR/auth.env"; fi
  if should_run generic;  then run_suite_container "auth/generic"  "$GO_IMAGE"       "$SCRIPT_DIR/suites/generic.sh"  "$WORK_DIR/auth.env"; fi
  if should_run apt;      then run_suite_container "auth/apt"      "$GO_IMAGE"       "$SCRIPT_DIR/suites/apt.sh"      "$WORK_DIR/auth.env"; fi
  if should_run git;      then run_suite_container "auth/git"      "$GO_IMAGE"       "$SCRIPT_DIR/suites/git.sh"      "$WORK_DIR/auth.env"; fi
  if should_run oci;      then run_suite_container "auth/oci"      "$GO_IMAGE"       "$SCRIPT_DIR/suites/oci.sh"      "$WORK_DIR/auth.env"; fi

  stop_cairn "$cname"
}

run_upstreams_suite() {
  banner "Suite 3: Live pull-through caches against public registries"
  cat > "$WORK_DIR/cairn-upstreams.yaml" <<'EOF'
version: 1
storage:
  sqlite:
    dir: /data
server:
  http:
    listen: 0.0.0.0:5000
packages:
  go:
    upstreams:
      - name: golang
        url: https://proxy.golang.org
        exclude: ["example.com/private/**"]
        index_ttl: 5m
        fallback_on_error: true
  npm:
    upstreams:
      - name: npmjs
        url: https://registry.npmjs.org
        exclude: ["@mycorp/**"]
        index_ttl: 5m
        fallback_on_error: true
  pypi:
    upstreams:
      - name: pypi
        url: https://pypi.org/simple
        exclude: ["mycorp-*"]
        index_ttl: 5m
        fallback_on_error: true
  cargo:
    upstreams:
      - name: cratesio
        url: https://index.crates.io
        exclude: ["mycorp-*"]
        index_ttl: 5m
        fallback_on_error: true
  nuget:
    upstreams:
      - name: nugetorg
        url: https://api.nuget.org/v3/index.json
        exclude: ["MyCorp.*"]
        index_ttl: 5m
        fallback_on_error: true
EOF
  "$WORK_DIR/cairn" validate -config "$WORK_DIR/cairn-upstreams.yaml"

  local cname="${RUN_ID}-upstreams"
  start_cairn "$cname" "$WORK_DIR/cairn-upstreams.yaml" "$WORK_DIR/data-upstreams"
  run_suite_container "upstreams/live" "$GO_IMAGE" "$SCRIPT_DIR/suites/upstreams.sh"
  stop_cairn "$cname"
}

case "$MODE" in
  default)
    run_open_suite
    run_auth_suite
    ;;
  open)
    run_open_suite
    ;;
  auth)
    run_auth_suite
    ;;
  upstreams)
    run_upstreams_suite
    ;;
  all)
    run_open_suite
    run_auth_suite
    run_upstreams_suite
    ;;
  *)
    echo "unsupported --mode $MODE (want default, open, auth, upstreams, or all)" >&2
    exit 2
    ;;
esac

if [[ "$FAILED" -ne 0 ]]; then
  echo "E2E FAILED" >&2
  exit 1
fi
banner "ALL E2E SUITES PASSED"

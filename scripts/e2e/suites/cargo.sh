#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

mkdir -p "${CARGO_HOME:-/root/.cargo}"
cat > "${CARGO_HOME:-/root/.cargo}/config.toml" <<'EOF'
[registry]
global-credential-providers = ["cargo:token"]

[registries.cairn]
index = "sparse+http://cairn:5000/pkg/cargo/index/"
EOF

mkdir -p /work && cd /work
cargo new --lib acme_hello
cd acme_hello
cat > Cargo.toml <<'EOF'
[package]
name = "acme_hello"
version = "0.1.0"
edition = "2021"
description = "Acme Rust crate"
license = "MIT"
EOF
cat > src/lib.rs <<'EOF'
pub fn greet() -> &'static str { "hello from cairn cargo!" }
EOF

if [ "${AUTH_MODE:-0}" = "1" ]; then
  if CARGO_REGISTRIES_CAIRN_TOKEN="$RO_TOK" cargo publish --registry cairn --allow-dirty >/dev/null 2>&1; then
    echo "expected read-only token cargo publish to fail" >&2; exit 1
  fi
  PUBLISH_TOK="$RW_TOK"
  READ_TOK="$RO_TOK"
else
  PUBLISH_TOK="dummy"
  READ_TOK="dummy"
fi

CARGO_REGISTRIES_CAIRN_TOKEN="$PUBLISH_TOK" cargo publish --registry cairn --allow-dirty
CARGO_REGISTRIES_CAIRN_TOKEN="$READ_TOK" cargo search --registry cairn acme | grep -q "acme_hello"

cd /work
cargo new consumer
cd consumer
cat >> Cargo.toml <<'EOF'
acme_hello = { version = "0.1.0", registry = "cairn" }
EOF
cat > src/main.rs <<'EOF'
fn main() { println!("{}", acme_hello::greet()); }
EOF
out="$(CARGO_REGISTRIES_CAIRN_TOKEN="$READ_TOK" cargo run)"
test "$out" = "hello from cairn cargo!"

if [ "${AUTH_MODE:-0}" = "1" ]; then
  if CARGO_REGISTRIES_CAIRN_TOKEN="$RO_TOK" cargo yank --registry cairn --version 0.1.0 acme_hello >/dev/null 2>&1; then
    echo "expected read-only token yank to fail" >&2; exit 1
  fi
fi
CARGO_REGISTRIES_CAIRN_TOKEN="$PUBLISH_TOK" cargo yank --registry cairn --version 0.1.0 acme_hello
CARGO_REGISTRIES_CAIRN_TOKEN="$PUBLISH_TOK" cargo yank --registry cairn --undo --version 0.1.0 acme_hello

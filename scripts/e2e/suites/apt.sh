#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

ARCH="$(dpkg --print-architecture)"
mkdir -p /work/pkg/DEBIAN /work/pkg/usr/local/bin
cat > /work/pkg/DEBIAN/control <<EOF
Package: acme-hello
Version: 1.0.0-1
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Cairn E2E <e2e@cairn.local>
Description: Acme hello package built for Cairn APT E2E
EOF
cat > /work/pkg/usr/local/bin/acme-hello <<'EOF'
#!/bin/sh
echo "hello from cairn apt!"
EOF
chmod 0755 /work/pkg/usr/local/bin/acme-hello
dpkg-deb --build /work/pkg /work/acme-hello_1.0.0-1_${ARCH}.deb >/dev/null

# Build a Debian native source package (.tar.gz + .dsc).
mkdir -p /work/srcpkg/acme-hello-1.0.0
printf 'hello source from cairn!\n' > /work/srcpkg/acme-hello-1.0.0/README.txt
tar -czf /work/acme-hello_1.0.0-1.tar.gz -C /work/srcpkg acme-hello-1.0.0

TAR_SIZE="$(wc -c < /work/acme-hello_1.0.0-1.tar.gz | tr -d ' ')"
TAR_MD5="$(md5sum /work/acme-hello_1.0.0-1.tar.gz | awk '{print $1}')"
TAR_SHA1="$(sha1sum /work/acme-hello_1.0.0-1.tar.gz | awk '{print $1}')"
TAR_SHA256="$(sha256sum /work/acme-hello_1.0.0-1.tar.gz | awk '{print $1}')"

cat > /work/acme-hello_1.0.0-1.dsc <<EOF
Format: 3.0 (native)
Source: acme-hello
Binary: acme-hello
Architecture: any
Version: 1.0.0-1
Maintainer: Cairn E2E <e2e@cairn.local>
Standards-Version: 4.6.2
Checksums-Sha1:
 ${TAR_SHA1} ${TAR_SIZE} acme-hello_1.0.0-1.tar.gz
Checksums-Sha256:
 ${TAR_SHA256} ${TAR_SIZE} acme-hello_1.0.0-1.tar.gz
Files:
 ${TAR_MD5} ${TAR_SIZE} acme-hello_1.0.0-1.tar.gz
EOF

# Isolate APT sources strictly to Cairn.
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
mkdir -p /etc/apt/keyrings
curl -fsS http://cairn:5000/pkg/apt/key.gpg -o /etc/apt/keyrings/cairn.asc

cat > /etc/apt/sources.list.d/cairn.sources <<'EOF'
Types: deb deb-src
URIs: http://cairn:5000/pkg/apt
Suites: bookworm
Components: main
Signed-By: /etc/apt/keyrings/cairn.asc
EOF

if [ "${AUTH_MODE:-0}" = "1" ]; then
  # Unauthenticated upload must return 401; pull-only token must return 403.
  code="$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary @/work/acme-hello_1.0.0-1_${ARCH}.deb http://cairn:5000/pkg/apt/pool/bookworm/main)"
  test "$code" = "401"
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $RO_TOK" -X PUT --data-binary @/work/acme-hello_1.0.0-1_${ARCH}.deb http://cairn:5000/pkg/apt/pool/bookworm/main)"
  test "$code" = "403"

  # Upload binary + source with RW token.
  curl -fsS -H "Authorization: Bearer $RW_TOK" -X PUT --data-binary @/work/acme-hello_1.0.0-1_${ARCH}.deb http://cairn:5000/pkg/apt/pool/bookworm/main >/dev/null
  curl -fsS -H "Authorization: Bearer $RW_TOK" \
    -F "dsc=@/work/acme-hello_1.0.0-1.dsc" \
    -F "tar=@/work/acme-hello_1.0.0-1.tar.gz" \
    http://cairn:5000/pkg/apt/source/bookworm/main >/dev/null

  # Unauthenticated apt-get update must fail.
  if apt-get update 2>/dev/null; then
    echo "unauthenticated apt-get update unexpectedly succeeded" >&2
    exit 1
  fi

  # Configure APT Basic auth credentials for pull-only reader user
  # (modern apt requires explicit http:// prefix when testing over plain HTTP).
  mkdir -p /etc/apt/auth.conf.d
  cat > /etc/apt/auth.conf.d/cairn.conf <<EOF
machine http://cairn:5000 login ${READER_USER} password ${READER_PASS}
EOF
  chmod 0600 /etc/apt/auth.conf.d/cairn.conf
else
  # Open mode: upload binary via PUT and source via multipart POST.
  curl -fsS -X PUT --data-binary @/work/acme-hello_1.0.0-1_${ARCH}.deb http://cairn:5000/pkg/apt/pool/bookworm/main >/dev/null
  curl -fsS \
    -F "dsc=@/work/acme-hello_1.0.0-1.dsc" \
    -F "tar=@/work/acme-hello_1.0.0-1.tar.gz" \
    http://cairn:5000/pkg/apt/source/bookworm/main >/dev/null
fi

# Real Debian apt-get update (verifies InRelease PGP signature + Packages.gz + Sources.gz).
apt-get update

# Install binary package and run it!
DEBIAN_FRONTEND=noninteractive apt-get install -y acme-hello
out="$(acme-hello)"
test "$out" = "hello from cairn apt!"

# Fetch source package via real apt-get source (verifies Sources.gz + .dsc + tarball hashes).
mkdir -p /work/src-dl && cd /work/src-dl
apt-get source --download-only acme-hello
test -f acme-hello_1.0.0-1.dsc
test -f acme-hello_1.0.0-1.tar.gz

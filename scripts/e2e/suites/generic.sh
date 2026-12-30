#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

mkdir -p /work/generic
printf 'hello-from-cairn-generic-binary-v1.0.0\n' > /work/generic/acme-cli-linux-amd64
EXPECTED_SHA256="$(sha256sum /work/generic/acme-cli-linux-amd64 | awk '{print $1}')"
EXPECTED_SHA512="$(sha512sum /work/generic/acme-cli-linux-amd64 | awk '{print $1}')"

BASE="http://cairn:5000/pkg/generic/acme/cli"

if [ "${AUTH_MODE:-0}" = "1" ]; then
  code="$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary @/work/generic/acme-cli-linux-amd64 "$BASE/v1.0.0/acme-cli-linux-amd64")"
  test "$code" = "401"
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $RO_TOK" -X PUT --data-binary @/work/generic/acme-cli-linux-amd64 "$BASE/v1.0.0/acme-cli-linux-amd64")"
  test "$code" = "403"

  curl -fsS -H "Authorization: Bearer $RW_TOK" -X PUT --data-binary @/work/generic/acme-cli-linux-amd64 "$BASE/v1.0.0/acme-cli-linux-amd64" >/dev/null
  printf '# Release v1.0.0\n' | curl -fsS -H "Authorization: Bearer $RW_TOK" -X PUT --data-binary @- "$BASE/v1.0.0/_notes" >/dev/null

  code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/latest/acme-cli-linux-amd64")"
  test "$code" = "401"

  curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/versions.json" | grep -q '"v1.0.0"'
  curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/latest/acme-cli-linux-amd64" -o /work/generic/got-latest
  curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/v1.0.0/SHA256SUMS" -o /work/generic/SHA256SUMS
  got_sha256="$(curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/v1.0.0/acme-cli-linux-amd64.sha256" | awk '{print $1}')"
  got_sha512="$(curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/v1.0.0/acme-cli-linux-amd64.sha512" | awk '{print $1}')"
else
  curl -fsS -X PUT --data-binary @/work/generic/acme-cli-linux-amd64 "$BASE/v1.0.0/acme-cli-linux-amd64" >/dev/null
  printf '# Release v1.0.0\n' | curl -fsS -X PUT --data-binary @- "$BASE/v1.0.0/_notes" >/dev/null

  curl -fsS "$BASE/versions.json" | grep -q '"v1.0.0"'
  curl -fsS "$BASE/latest/acme-cli-linux-amd64" -o /work/generic/got-latest
  curl -fsS "$BASE/v1.0.0/SHA256SUMS" -o /work/generic/SHA256SUMS
  got_sha256="$(curl -fsS "$BASE/v1.0.0/acme-cli-linux-amd64.sha256" | awk '{print $1}')"
  got_sha512="$(curl -fsS "$BASE/v1.0.0/acme-cli-linux-amd64.sha512" | awk '{print $1}')"
fi

cmp -s /work/generic/acme-cli-linux-amd64 /work/generic/got-latest
test "$got_sha256" = "$EXPECTED_SHA256"
test "$got_sha512" = "$EXPECTED_SHA512"
(cd /work/generic && sha256sum -c SHA256SUMS >/dev/null)

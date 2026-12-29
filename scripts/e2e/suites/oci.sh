#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

# Health and readiness probes stay accessible regardless of auth configuration.
curl -fsS http://cairn:5000/healthz | grep -q '"ok"'
curl -fsS http://cairn:5000/readyz  | grep -q '"ok"'

if [ "${AUTH_MODE:-0}" = "1" ]; then
  code="$(curl -s -o /dev/null -w '%{http_code}' http://cairn:5000/v2/)"
  test "$code" = "401"

  catalog="$(curl -fsS -u "$READER_USER:$READER_PASS" http://cairn:5000/v2/_catalog)"
  echo "catalog: $catalog"
  # Verify temporary staging repo is pruned and never leaks into /v2/_catalog.
  if echo "$catalog" | grep -q "cairn-staging"; then
    echo "ERROR: staging repo leaked into /v2/_catalog" >&2; exit 1
  fi

  # Read-only user denied push; scoped token denied out-of-scope, allowed in-scope.
  code="$(curl -s -o /dev/null -w '%{http_code}' -X POST -u "$READER_USER:$READER_PASS" http://cairn:5000/v2/acme/app/blobs/uploads/)"
  test "$code" = "403"
  code="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $RW_TOK" http://cairn:5000/v2/other/app/blobs/uploads/)"
  test "$code" = "403"
  code="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $RW_TOK" http://cairn:5000/v2/acme/app/blobs/uploads/)"
  test "$code" = "202"
else
  curl -fsS http://cairn:5000/v2/ >/dev/null
  catalog="$(curl -fsS http://cairn:5000/v2/_catalog)"
  echo "catalog: $catalog"
  if echo "$catalog" | grep -q "cairn-staging"; then
    echo "ERROR: staging repo leaked into /v2/_catalog" >&2; exit 1
  fi
fi

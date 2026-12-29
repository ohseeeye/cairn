#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

mkdir -p /work/pkg /work/consumer
cat > /work/pkg/package.json <<'EOF'
{"name":"@acme/hello","version":"1.0.0","description":"Acme npm package","main":"index.js"}
EOF
cat > /work/pkg/index.js <<'EOF'
module.exports = { greet: () => "hello from cairn npm!" };
EOF

if [ "${AUTH_MODE:-0}" = "1" ]; then
  cat > /work/ro.npmrc <<EOF
registry=http://cairn:5000/pkg/npm/
//cairn:5000/pkg/npm/:_authToken=$RO_TOK
EOF
  cat > /work/rw.npmrc <<EOF
registry=http://cairn:5000/pkg/npm/
//cairn:5000/pkg/npm/:_authToken=$RW_TOK
EOF

  cd /work/pkg
  if npm publish --userconfig /work/ro.npmrc --cache /work/cache >/dev/null 2>&1; then
    echo "expected read-only _authToken publish to fail" >&2; exit 1
  fi

  mkdir -p /work/denied
  cat > /work/denied/package.json <<'EOF'
{"name":"@other/denied","version":"1.0.0","main":"index.js"}
EOF
  echo 'module.exports = {};' > /work/denied/index.js
  cd /work/denied
  if npm publish --userconfig /work/rw.npmrc --cache /work/cache >/dev/null 2>&1; then
    echo "expected out-of-scope @other/denied publish to fail" >&2; exit 1
  fi

  cd /work/pkg
  npm publish --userconfig /work/rw.npmrc --cache /work/cache
  INSTALL_RC=/work/ro.npmrc
else
  cat > /work/open.npmrc <<'EOF'
registry=http://cairn:5000/pkg/npm/
//cairn:5000/pkg/npm/:_auth=ZHVtbXk6ZHVtbXk=
EOF
  cd /work/pkg
  npm publish --userconfig /work/open.npmrc --cache /work/cache
  INSTALL_RC=/work/open.npmrc
fi

cd /work/consumer
echo '{"name":"consumer","version":"1.0.0"}' > package.json
npm install --userconfig "$INSTALL_RC" --cache /work/cache @acme/hello
out="$(node -e "console.log(require('@acme/hello').greet())")"
test "$out" = "hello from cairn npm!"

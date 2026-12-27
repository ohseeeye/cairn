#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

pip install --quiet build twine

mkdir -p /work/acme_py/src/acme_py && cd /work/acme_py
cat > pyproject.toml <<'EOF'
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "Acme-Py"
version = "0.1.0"
description = "Acme Python package"
requires-python = ">=3.10"
EOF
cat > src/acme_py/__init__.py <<'EOF'
def greet():
    return "hello from cairn pypi!"
EOF
python -m build --quiet

if [ "${AUTH_MODE:-0}" = "1" ]; then
  if twine upload --non-interactive --repository-url http://cairn:5000/pkg/pypi/ -u __token__ -p "$RO_TOK" dist/* >/dev/null 2>&1; then
    echo "expected read-only __token__ upload to fail" >&2; exit 1
  fi
  twine upload --non-interactive --repository-url http://cairn:5000/pkg/pypi/ -u __token__ -p "$RW_TOK" dist/*
  INDEX_URL="http://${READER_USER}:${READER_PASS}@cairn:5000/pkg/pypi/simple/"
else
  twine upload --non-interactive --repository-url http://cairn:5000/pkg/pypi/ -u dummy -p dummy dist/*
  if twine upload --non-interactive --repository-url http://cairn:5000/pkg/pypi/ -u dummy -p dummy dist/* >/dev/null 2>&1; then
    echo "expected duplicate upload to return 409" >&2; exit 1
  fi
  INDEX_URL="http://cairn:5000/pkg/pypi/simple/"
fi

python -m venv /work/venv
/work/venv/bin/pip install --quiet --no-cache-dir --index-url "$INDEX_URL" --trusted-host cairn Acme-Py
out="$(/work/venv/bin/python -c 'import acme_py; print(acme_py.greet())')"
test "$out" = "hello from cairn pypi!"

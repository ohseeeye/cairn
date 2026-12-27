#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

export GIT_TERMINAL_PROMPT=0
git config --global user.name "Cairn E2E"
git config --global user.email "e2e@cairn.local"

if [ "${AUTH_MODE:-0}" = "1" ]; then
  # Unauthenticated clone must fail.
  if git clone http://cairn:5000/git/acme/app.git /work/unauth 2>/dev/null; then
    echo "unauthenticated git clone unexpectedly succeeded" >&2
    exit 1
  fi

  # Push with release-bot RW token (__token__:<token>) to acme/app succeeds.
  mkdir -p /work/src && cd /work/src
  git init -b main >/dev/null
  printf 'hello from cairn git\n' > README.md
  git add README.md
  git commit -m "Initial commit" >/dev/null
  git push "http://__token__:${RW_TOK}@cairn:5000/git/acme/app.git" main

  # Pull-only reader Basic user can clone, but cannot push.
  git clone "http://${READER_USER}:${READER_PASS}@cairn:5000/git/acme/app.git" /work/reader
  test "$(cat /work/reader/README.md)" = "hello from cairn git"
  cd /work/reader
  printf 'blocked\n' > blocked.txt
  git add blocked.txt
  git commit -m "Blocked push" >/dev/null
  if git push origin main 2>/dev/null; then
    echo "pull-only user git push unexpectedly succeeded" >&2
    exit 1
  fi

  # Pull-only token can clone, but cannot push.
  git clone "http://__token__:${RO_TOK}@cairn:5000/git/acme/app.git" /work/ro-clone
  test "$(cat /work/ro-clone/README.md)" = "hello from cairn git"
  exit 0
fi

# Open mode: full Protocol v2 + v1 lifecycle including thin packs, shallow clones,
# annotated tags, atomic multi-branch push, and branch deletion.
REPO_URL="http://cairn:5000/git/acme/e2e-repo.git"

# 1. Clone empty repo.
git -c protocol.version=2 clone "$REPO_URL" /work/empty-clone

# 2. Push initial commit + thin-pack delta commit + annotated tag.
mkdir -p /work/src && cd /work/src
git init -b main >/dev/null
git remote add origin "$REPO_URL"
i=0
while [ "$i" -lt 100 ]; do
  printf 'line %s: cairn git e2e test data\n' "$i" >> big.txt
  i=$((i + 1))
done
printf '# E2E Repo\n' > README.md
git add .
git commit -m "Initial commit" >/dev/null
git push -u origin main

printf 'line 100: delta edit\n' >> big.txt
git add big.txt
git commit -m "Second commit (thin pack)" >/dev/null
git tag -a v1.0.0 -m "Release v1.0.0"
git push origin main --tags

# 3. Clone with Protocol v2 and Protocol v1.
git -c protocol.version=2 clone "$REPO_URL" /work/clone-v2
test "$(git -C /work/clone-v2 rev-list --count HEAD)" = "2"
git -C /work/clone-v2 tag -l | grep -qx "v1.0.0"

git -c protocol.version=1 clone "$REPO_URL" /work/clone-v1
test "$(git -C /work/clone-v1 rev-list --count HEAD)" = "2"
git -C /work/clone-v1 tag -l | grep -qx "v1.0.0"

# 4. Shallow clone (--depth 1) + --unshallow in both v2 and v1.
git -c protocol.version=2 clone --depth 1 "$REPO_URL" /work/shallow-v2
test "$(git -C /work/shallow-v2 rev-list --count HEAD)" = "1"
git -C /work/shallow-v2 -c protocol.version=2 fetch --unshallow
test "$(git -C /work/shallow-v2 rev-list --count HEAD)" = "2"

git -c protocol.version=1 clone --depth 1 "$REPO_URL" /work/shallow-v1
test "$(git -C /work/shallow-v1 rev-list --count HEAD)" = "1"
git -C /work/shallow-v1 -c protocol.version=1 fetch --unshallow
test "$(git -C /work/shallow-v1 rev-list --count HEAD)" = "2"

# 5. Atomic multi-branch push + branch deletion.
cd /work/src
git checkout -b feature/test >/dev/null
printf 'feature\n' > feature.txt
git add feature.txt
git commit -m "Feature commit" >/dev/null
git push --atomic origin main feature/test
git push origin --delete feature/test

# 6. Verify OCI artifact + Forge UI visibility.
curl -fsS http://cairn:5000/v2/acme/e2e-repo/git/tags/list | grep -q '"_refs"'
curl -fsSL http://cairn:5000/git/acme/e2e-repo | grep -q 'acme/e2e-repo'

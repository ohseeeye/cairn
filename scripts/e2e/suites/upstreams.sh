#!/usr/bin/env sh
# Live pull-through cache verification against real public upstreams:
# proxy.golang.org, registry.npmjs.org, pypi.org/simple, index.crates.io, api.nuget.org.
set -eu

echo "=== 1. Go pull-through (proxy.golang.org) ==="
curl -fsS http://cairn:5000/pkg/go/golang.org/x/text/@v/v0.14.0.info | grep -q '"v0.14.0"'
curl -fsS -o /tmp/go.zip http://cairn:5000/pkg/go/golang.org/x/text/@v/v0.14.0.zip
test -s /tmp/go.zip
code="$(curl -s -o /dev/null -w '%{http_code}' http://cairn:5000/pkg/go/example.com/private/secret/@v/list)"
test "$code" = "404"

echo "=== 2. npm pull-through (registry.npmjs.org) ==="
pack="$(curl -fsS http://cairn:5000/pkg/npm/is-number)"
echo "$pack" | grep -q "http://cairn:5000/pkg/npm/is-number/-/is-number-7.0.0.tgz"
curl -fsS -o /tmp/npm.tgz http://cairn:5000/pkg/npm/is-number/-/is-number-7.0.0.tgz
test -s /tmp/npm.tgz
code="$(curl -s -o /dev/null -w '%{http_code}' http://cairn:5000/pkg/npm/@mycorp%2Fsecret)"
test "$code" = "404"

echo "=== 3. PyPI pull-through (pypi.org/simple) ==="
simple_json="$(curl -fsS -H 'Accept: application/vnd.pypi.simple.v1+json' http://cairn:5000/pkg/pypi/simple/six/)"
echo "$simple_json" | grep -q "http://cairn:5000/pkg/pypi/packages/six/six-1.16.0-py2.py3-none-any.whl"
curl -fsS -o /tmp/six.whl http://cairn:5000/pkg/pypi/packages/six/six-1.16.0-py2.py3-none-any.whl
test -s /tmp/six.whl
code="$(curl -s -o /dev/null -w '%{http_code}' http://cairn:5000/pkg/pypi/simple/mycorp-secret/)"
test "$code" = "404"

echo "=== 4. Cargo pull-through (index.crates.io) ==="
curl -fsS http://cairn:5000/pkg/cargo/index/cf/g-/cfg-if | grep -q '"1.0.0"'
curl -fsS -o /tmp/cfg-if.crate http://cairn:5000/pkg/cargo/api/v1/crates/cfg-if/1.0.0/download
test -s /tmp/cfg-if.crate
code="$(curl -s -o /dev/null -w '%{http_code}' http://cairn:5000/pkg/cargo/index/my/co/mycorp-secret)"
test "$code" = "404"

echo "=== 5. NuGet pull-through (api.nuget.org/v3/index.json) ==="
curl -fsS http://cairn:5000/pkg/nuget/v3-flatcontainer/newtonsoft.json/index.json | grep -q '"13.0.3"'
curl -fsS -o /tmp/newtonsoft.nupkg http://cairn:5000/pkg/nuget/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg
test -s /tmp/newtonsoft.nupkg
curl -fsS http://cairn:5000/pkg/nuget/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.nuspec | grep -q "Newtonsoft.Json"
code="$(curl -s -o /dev/null -w '%{http_code}' http://cairn:5000/pkg/nuget/v3-flatcontainer/mycorp.secret/index.json)"
test "$code" = "404"

echo "ALL_LIVE_UPSTREAMS_OK"

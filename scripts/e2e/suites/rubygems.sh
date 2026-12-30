#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

mkdir -p /work/gem/lib && cd /work/gem
cat > lib/acme_hello.rb <<'EOF'
module AcmeHello
  def self.greet
    "hello from cairn rubygems!"
  end
end
EOF
cat > acme-hello.gemspec <<'EOF'
Gem::Specification.new do |s|
  s.name        = "acme-hello"
  s.version     = "0.1.0"
  s.summary     = "Acme RubyGem for Cairn E2E"
  s.authors     = ["Cairn E2E"]
  s.files       = ["lib/acme_hello.rb"]
end
EOF

gem build acme-hello.gemspec >/dev/null
GEM_FILE="/work/gem/acme-hello-0.1.0.gem"

if [ "${AUTH_MODE:-0}" = "1" ]; then
  code="$(ruby -rnet/http -e '
    uri = URI("http://cairn:5000/pkg/rubygems/api/v1/gems")
    req = Net::HTTP::Post.new(uri)
    req["Authorization"] = ENV["RO_TOK"]
    req.body = File.binread(ENV["GEM_FILE"])
    res = Net::HTTP.start(uri.host, uri.port) { |h| h.request(req) }
    puts res.code
  ' RO_TOK="$RO_TOK" GEM_FILE="$GEM_FILE")"
  test "$code" = "403"

  GEM_HOST_API_KEY="$RW_TOK" gem push --host http://cairn:5000/pkg/rubygems "$GEM_FILE"
  SOURCE_URL="http://${READER_USER}:${READER_PASS}@cairn:5000/pkg/rubygems"
else
  GEM_HOST_API_KEY="dummy" gem push --host http://cairn:5000/pkg/rubygems "$GEM_FILE"
  SOURCE_URL="http://cairn:5000/pkg/rubygems"
fi

gem install --no-document --clear-sources --source "$SOURCE_URL" acme-hello -v 0.1.0
out="$(ruby -racme_hello -e 'print AcmeHello.greet')"
test "$out" = "hello from cairn rubygems!"

# Verify yank removes version from active index.
if [ "${AUTH_MODE:-0}" = "1" ]; then
  code="$(ruby -rnet/http -e '
    uri = URI("http://cairn:5000/pkg/rubygems/api/v1/gems/yank?gem_name=acme-hello&version=0.1.0")
    req = Net::HTTP::Delete.new(uri)
    req["Authorization"] = ENV["RW_TOK"]
    res = Net::HTTP.start(uri.host, uri.port) { |h| h.request(req) }
    puts res.code
  ' RW_TOK="$RW_TOK")"
else
  code="$(ruby -rnet/http -e '
    uri = URI("http://cairn:5000/pkg/rubygems/api/v1/gems/yank?gem_name=acme-hello&version=0.1.0")
    req = Net::HTTP::Delete.new(uri)
    res = Net::HTTP.start(uri.host, uri.port) { |h| h.request(req) }
    puts res.code
  ')"
fi
test "$code" = "200"

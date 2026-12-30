#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

mkdir -p /work/pkg/src /work/consumer
cat > /work/pkg/composer.json <<'EOF'
{
  "name": "acme/hello",
  "description": "Acme PHP Composer package",
  "version": "1.0.0",
  "type": "library",
  "autoload": {
    "psr-4": {
      "Acme\\": "src/"
    }
  }
}
EOF
cat > /work/pkg/src/Hello.php <<'EOF'
<?php
namespace Acme;
class Hello {
    public static function greet(): string {
        return "hello from cairn composer!";
    }
}
EOF

php -r '
$zip = new ZipArchive();
if ($zip->open("/work/acme-hello-1.0.0.zip", ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
    fwrite(STDERR, "failed to create zip\n");
    exit(1);
}
$zip->addFile("/work/pkg/composer.json", "composer.json");
$zip->addFile("/work/pkg/src/Hello.php", "src/Hello.php");
$zip->close();
'

if [ "${AUTH_MODE:-0}" = "1" ]; then
  code="$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary @/work/acme-hello-1.0.0.zip http://cairn:5000/pkg/composer/upload)"
  test "$code" = "401"
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $RO_TOK" -X PUT --data-binary @/work/acme-hello-1.0.0.zip http://cairn:5000/pkg/composer/upload)"
  test "$code" = "403"
  curl -fsS -H "Authorization: Bearer $RW_TOK" -X PUT --data-binary @/work/acme-hello-1.0.0.zip http://cairn:5000/pkg/composer/upload >/dev/null

  curl -fsS -u "$READER_USER:$READER_PASS" http://cairn:5000/pkg/composer/packages.json | grep -q '/pkg/composer/p2/%package%.json'
  curl -fsS -u "$READER_USER:$READER_PASS" http://cairn:5000/pkg/composer/p2/acme/hello.json | grep -q '"1.0.0"'

  cd /work/consumer
  composer config --global http-basic.cairn:5000 "$READER_USER" "$READER_PASS"
else
  curl -fsS -X PUT --data-binary @/work/acme-hello-1.0.0.zip http://cairn:5000/pkg/composer/upload >/dev/null
  curl -fsS http://cairn:5000/pkg/composer/packages.json | grep -q '/pkg/composer/p2/%package%.json'
  curl -fsS http://cairn:5000/pkg/composer/p2/acme/hello.json | grep -q '"1.0.0"'
  cd /work/consumer
fi

cat > /work/consumer/composer.json <<'EOF'
{
  "name": "acme/consumer",
  "config": {
    "secure-http": false
  },
  "repositories": [
    { "packagist.org": false },
    { "type": "composer", "url": "http://cairn:5000/pkg/composer" }
  ],
  "require": {
    "acme/hello": "1.0.0"
  }
}
EOF

COMPOSER_ALLOW_SUPERUSER=1 composer install --no-interaction --no-progress
out="$(php -r 'require "vendor/autoload.php"; echo \Acme\Hello::greet();')"
test "$out" = "hello from cairn composer!"

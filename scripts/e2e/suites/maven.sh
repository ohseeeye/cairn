#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

mkdir -p /work/maven
cat > /work/maven/acme-lib-1.0.0.pom <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId>
  <artifactId>acme-lib</artifactId>
  <version>1.0.0</version>
  <name>Acme Lib</name>
  <description>Acme Maven artifact for Cairn E2E</description>
</project>
EOF
printf 'PK\003\004fake-jar-payload-for-cairn-maven-e2e\n' > /work/maven/acme-lib-1.0.0.jar

JAR_SHA1="$(sha1sum /work/maven/acme-lib-1.0.0.jar | awk '{print $1}')"
JAR_SHA256="$(sha256sum /work/maven/acme-lib-1.0.0.jar | awk '{print $1}')"
POM_SHA256="$(sha256sum /work/maven/acme-lib-1.0.0.pom | awk '{print $1}')"

BASE="http://cairn:5000/pkg/maven/com/acme/acme-lib"

if [ "${AUTH_MODE:-0}" = "1" ]; then
  code="$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary @/work/maven/acme-lib-1.0.0.pom "$BASE/1.0.0/acme-lib-1.0.0.pom")"
  test "$code" = "401"
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $RO_TOK" -X PUT --data-binary @/work/maven/acme-lib-1.0.0.pom "$BASE/1.0.0/acme-lib-1.0.0.pom")"
  test "$code" = "403"

  curl -fsS -H "Authorization: Bearer $RW_TOK" -X PUT --data-binary @/work/maven/acme-lib-1.0.0.pom "$BASE/1.0.0/acme-lib-1.0.0.pom" >/dev/null
  curl -fsS -H "Authorization: Bearer $RW_TOK" -X PUT --data-binary @/work/maven/acme-lib-1.0.0.jar "$BASE/1.0.0/acme-lib-1.0.0.jar" >/dev/null
  printf '%s' "$JAR_SHA256" | curl -fsS -H "Authorization: Bearer $RW_TOK" -X PUT --data-binary @- "$BASE/1.0.0/acme-lib-1.0.0.jar.sha256" >/dev/null

  code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/maven-metadata.xml")"
  test "$code" = "401"

  curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/maven-metadata.xml" | grep -q '<version>1.0.0</version>'
  curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/1.0.0/acme-lib-1.0.0.pom" -o /work/maven/got.pom
  curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/1.0.0/acme-lib-1.0.0.jar" -o /work/maven/got.jar
  got_sha1="$(curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/1.0.0/acme-lib-1.0.0.jar.sha1" | tr -d '[:space:]')"
  got_sha256="$(curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/1.0.0/acme-lib-1.0.0.jar.sha256" | tr -d '[:space:]')"
  got_pom_sha256="$(curl -fsS -u "$READER_USER:$READER_PASS" "$BASE/1.0.0/acme-lib-1.0.0.pom.sha256" | tr -d '[:space:]')"
else
  curl -fsS -X PUT --data-binary @/work/maven/acme-lib-1.0.0.pom "$BASE/1.0.0/acme-lib-1.0.0.pom" >/dev/null
  curl -fsS -X PUT --data-binary @/work/maven/acme-lib-1.0.0.jar "$BASE/1.0.0/acme-lib-1.0.0.jar" >/dev/null

  curl -fsS "$BASE/maven-metadata.xml" | grep -q '<version>1.0.0</version>'
  curl -fsS "$BASE/1.0.0/acme-lib-1.0.0.pom" -o /work/maven/got.pom
  curl -fsS "$BASE/1.0.0/acme-lib-1.0.0.jar" -o /work/maven/got.jar
  got_sha1="$(curl -fsS "$BASE/1.0.0/acme-lib-1.0.0.jar.sha1" | tr -d '[:space:]')"
  got_sha256="$(curl -fsS "$BASE/1.0.0/acme-lib-1.0.0.jar.sha256" | tr -d '[:space:]')"
  got_pom_sha256="$(curl -fsS "$BASE/1.0.0/acme-lib-1.0.0.pom.sha256" | tr -d '[:space:]')"
fi

cmp -s /work/maven/acme-lib-1.0.0.pom /work/maven/got.pom
cmp -s /work/maven/acme-lib-1.0.0.jar /work/maven/got.jar
test "$got_sha1" = "$JAR_SHA1"
test "$got_sha256" = "$JAR_SHA256"
test "$got_pom_sha256" = "$POM_SHA256"

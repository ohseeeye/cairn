#!/usr/bin/env sh
set -eu
[ -f /auth.env ] && . /auth.env

mkdir -p /work/zipbuild/example.com/acme/hello@v1.0.0
cat > /work/zipbuild/example.com/acme/hello@v1.0.0/go.mod <<'EOF'
module example.com/acme/hello

go 1.22
EOF
cat > /work/zipbuild/example.com/acme/hello@v1.0.0/hello.go <<'EOF'
package hello

func Greet() string { return "hello from cairn go!" }
EOF

cat > /work/pack.go <<'EOF'
package main

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
)

func main() {
	f, err := os.Create("/work/v1.0.0.zip")
	if err != nil {
		panic(err)
	}
	zw := zip.NewWriter(f)
	err = filepath.Walk("/work/zipbuild", func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel("/work/zipbuild", p)
		w, err := zw.Create(rel)
		if err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(w, in)
		return err
	})
	if err != nil {
		panic(err)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
EOF
go run /work/pack.go

if [ "${AUTH_MODE:-0}" = "1" ]; then
  code="$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary @/work/v1.0.0.zip http://cairn:5000/pkg/go/upload)"
  test "$code" = "401"
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $RO_TOK" -X PUT --data-binary @/work/v1.0.0.zip http://cairn:5000/pkg/go/upload)"
  test "$code" = "403"
  curl -fsS -H "Authorization: Bearer $RW_TOK" -X PUT --data-binary @/work/v1.0.0.zip http://cairn:5000/pkg/go/upload >/dev/null
  curl -fsS -u "$READER_USER:$READER_PASS" http://cairn:5000/pkg/go/example.com/acme/hello/@v/list | grep -qx "v1.0.0"
  curl -fsS -H "Authorization: Bearer $RO_TOK" http://cairn:5000/pkg/go/example.com/acme/hello/@v/v1.0.0.info | grep -q '"v1.0.0"'
  exit 0
fi

curl -fsS -X PUT --data-binary @/work/v1.0.0.zip http://cairn:5000/pkg/go/upload >/dev/null
mkdir -p /work/consumer && cd /work/consumer
cat > go.mod <<'EOF'
module consumer

go 1.22
EOF
cat > main.go <<'EOF'
package main

import (
	"fmt"
	"example.com/acme/hello"
)

func main() {
	fmt.Println(hello.Greet())
}
EOF
GOPROXY=http://cairn:5000/pkg/go GOSUMDB=off go get example.com/acme/hello@v1.0.0
out="$(go run .)"
test "$out" = "hello from cairn go!"

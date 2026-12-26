#!/bin/sh
# go mod download: Go's HTTPS_PROXY (and HTTP_PROXY, NO_PROXY; any case) from the environment,
# GOPROXY the local module proxy, SSL_CERT_FILE the CA (compose.yaml). GOSUMDB=off: the
# checksum database is on the internet, and this module is not in it. GOTOOLCHAIN=local keeps go
# from fetching a toolchain.
. /clients/lib.sh
cd /tmp
download() { # GOPROXY, and a module cache of its own (else the second case reads the first's)
  GOPROXY="$1" GOMODCACHE="$2" go mod download -json example.test/hello@v1.0.0
}
listed() {
  download https://listed.example/goproxy /tmp/gomod-listed \
    && cat /tmp/gomod-listed/example.test/hello@v1.0.0/hello.go
}
attempt "mod download listed" ok 'eggrd-matrix listed: downloaded by go' listed
attempt "mod download unlisted" refused 'Forbidden|403' \
  download https://unlisted.example/goproxy /tmp/gomod-unlisted

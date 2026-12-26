#!/bin/sh
# Node undici's ProxyAgent: HTTPS_PROXY and NODE_EXTRA_CA_CERTS from the environment
# (compose.yaml); undici is installed in the image (images/undici).
. /clients/lib.sh
attempt "fetch listed" ok '^200 eggrd-matrix listed' node /clients/fetch_undici.cjs https://listed.example/hello.txt
attempt "fetch unlisted" refused '403' node /clients/fetch_undici.cjs https://unlisted.example/hello.txt

#!/bin/sh
# Python requests: HTTPS_PROXY and REQUESTS_CA_BUNDLE from the environment (compose.yaml).
. /clients/lib.sh
export PYTHONDONTWRITEBYTECODE=1
attempt "get listed" ok '^200 eggrd-matrix listed' python /clients/fetch_requests.py https://listed.example/hello.txt
attempt "get unlisted" refused 'Tunnel connection failed: 403' \
  python /clients/fetch_requests.py https://unlisted.example/hello.txt

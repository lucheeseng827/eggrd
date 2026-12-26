#!/bin/sh
# pip: --proxy (pip reads HTTPS_PROXY/https_proxy too) and --cert for the CA (or PIP_CERT), from
# a local simple index. --disable-pip-version-check keeps pip from asking pypi.org on its own.
# Credentials (the auth pass) go in --proxy's URL.
. /clients/lib.sh
export HOME=/tmp PYTHONDONTWRITEBYTECODE=1
pip_from() { # the proxy URL, the index URL, then pip's own arguments
  proxy="$1" index="$2"
  shift 2
  pip install --no-cache-dir --disable-pip-version-check --no-input --target /tmp/site \
    --proxy "$proxy" --cert /fixtures/pki/ca.pem --index-url "$index" "$@" eggrd-matrix-pkg
}
install_listed() { # the proxy URL
  rm -rf /tmp/site && pip_from "$1" https://listed.example/simple/ \
    && python -c 'import sys; sys.path.insert(0, "/tmp/site"); import eggrd_matrix_pkg as p; print(p.WHO)'
}
case "$PASS" in
edge)
  attempt "install listed" ok 'eggrd-matrix listed: installed by pip' install_listed "$PROXY"
  # pip retries a failed connection 5 times with backoff by default (several seconds before it
  # gives up, every attempt refused at once); --retries 0 shows the refusal itself. Without
  # retries pip prints the proxy's answer only in its debug output (-vvv); without -vvv it says
  # only "No matching distribution found".
  attempt "install unlisted (--retries 0)" refused 'Tunnel connection failed: 403' \
    pip_from "$PROXY" https://unlisted.example/simple/ --retries 0 -vvv
  attempt "install unlisted (pip's default retries)" refused15 'Tunnel connection failed: 403' \
    pip_from "$PROXY" https://unlisted.example/simple/
  ;;
chained)
  attempt "install listed" ok 'eggrd-matrix listed: installed by pip' install_listed "$PROXY"
  attempt "install unlisted (--retries 0)" refused 'Tunnel connection failed: 403' \
    pip_from "$PROXY" https://unlisted.example/simple/ --retries 0 -vvv
  ;;
auth)
  attempt "install listed, credentials in --proxy" ok 'eggrd-matrix listed: installed by pip' \
    install_listed "$(creds_in "$CREDS")"
  attempt "install listed, no credentials (--retries 0)" refused 'Tunnel connection failed: 407' \
    pip_from "$PROXY" https://listed.example/simple/ --retries 0 -vvv
  attempt "install listed, a wrong password (--retries 0)" refused 'Tunnel connection failed: 407' \
    pip_from "$(creds_in "${CREDS%%:*}:wrong-password")" https://listed.example/simple/ --retries 0 -vvv
  attempt "install unlisted, credentials (--retries 0)" refused 'Tunnel connection failed: 403' \
    pip_from "$(creds_in "$CREDS")" https://unlisted.example/simple/ --retries 0 -vvv
  ;;
esac

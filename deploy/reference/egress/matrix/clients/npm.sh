#!/bin/sh
# npm: its `https-proxy` and `proxy` settings (given as flags here; `npm config set https-proxy
# ...`, an .npmrc or npm_config_https_proxy do the same) and `cafile` for the CA, from a local
# registry. --no-audit, --no-fund and --no-update-notifier keep npm from asking
# registry.npmjs.org on its own.
. /clients/lib.sh
export HOME=/tmp npm_config_cache=/tmp/.npm
npm_from() { # registry
  rm -rf /tmp/app && mkdir -p /tmp/app
  npm install --prefix /tmp/app --registry "$1" \
    --https-proxy "$PROXY" --proxy "$PROXY" --cafile /fixtures/pki/ca.pem \
    --no-audit --no-fund --no-update-notifier eggrd-matrix-pkg
}
install_listed() {
  npm_from https://listed.example/npm/ \
    && node -e 'console.log(require("/tmp/app/node_modules/eggrd-matrix-pkg"))'
}
attempt "install listed" ok 'eggrd-matrix listed: installed by npm' install_listed
# npm's default retries (fetch-retries) do not apply: it reports the proxy's 403 at once, as
# E403, though its words ("forbidden by your security policy") read as the registry's.
attempt "install unlisted" refused 'code E403' npm_from https://unlisted.example/npm/

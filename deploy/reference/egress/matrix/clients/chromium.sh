#!/bin/sh
# Chromium (Playwright's build) with --proxy-server, and with --proxy-pac-url naming eggrd's own
# PAC file (egress.pac). Chromium ignores HTTPS_PROXY when either flag is given. The CA goes into
# Chromium's NSS database ($HOME/.pki/nssdb) with certutil (images/playwright adds it).
# Credentials (the auth pass) go to Playwright's proxy setting (browse.cjs says why).
. /clients/lib.sh
export HOME=/tmp
nssdb="sql:$HOME/.pki/nssdb"
mkdir -p "$HOME/.pki/nssdb"
certutil -d "$nssdb" -N --empty-password
certutil -d "$nssdb" -A -t "C,," -n "eggrd matrix test CA" -i /fixtures/pki/ca.pem
browse() { node /clients/browse.cjs "$@"; }
case "$PASS" in
edge)
  attempt "--proxy-server, listed" ok '^200 eggrd-matrix listed' \
    browse https://listed.example/ --proxy-server="$PROXY"
  attempt "--proxy-server, unlisted" refused 'ERR_TUNNEL_CONNECTION_FAILED' \
    browse https://unlisted.example/ --proxy-server="$PROXY"
  attempt "--proxy-pac-url, listed" ok '^200 eggrd-matrix listed' \
    browse https://listed.example/ --proxy-pac-url=http://edge:3128/proxy.pac
  attempt "--proxy-pac-url, unlisted" refused 'ERR_TUNNEL_CONNECTION_FAILED' \
    browse https://unlisted.example/ --proxy-pac-url=http://edge:3128/proxy.pac
  ;;
chained)
  attempt "--proxy-server, listed" ok '^200 eggrd-matrix listed' \
    browse https://listed.example/ --proxy-server="$PROXY"
  attempt "--proxy-server, unlisted" refused 'ERR_TUNNEL_CONNECTION_FAILED' \
    browse https://unlisted.example/ --proxy-server="$PROXY"
  ;;
auth)
  attempt "listed, credentials in Playwright's proxy" ok '^200 eggrd-matrix listed' \
    browse https://listed.example/ --proxy-server="$(creds_in "$CREDS")"
  # Playwright cancels a 407 it has no answer for (browse.cjs): at once without credentials,
  # and after one more 407 with a wrong password. eggrd's 407s are in its log (matrix.sh).
  attempt "listed, no credentials" refused 'ERR_INVALID_AUTH_CREDENTIALS' \
    browse https://listed.example/ --proxy-server="$PROXY"
  attempt "listed, a wrong password" refused 'ERR_HTTP_RESPONSE_CODE_FAILURE' \
    browse https://listed.example/ --proxy-server="$(creds_in "${CREDS%%:*}:wrong-password")"
  attempt "unlisted, credentials" refused 'ERR_TUNNEL_CONNECTION_FAILED' \
    browse https://unlisted.example/ --proxy-server="$(creds_in "$CREDS")"
  ;;
esac

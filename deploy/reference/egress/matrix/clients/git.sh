#!/bin/sh
# git: `git config http.proxy` (given here with -c, as a user's ~/.gitconfig or the repository's
# config would hold it) and http.sslCAInfo for the CA. git also reads https_proxy/HTTPS_PROXY
# when http.proxy is unset. The fixture is served over "dumb" HTTP: git asks for smart HTTP
# first and falls back. Credentials (the auth pass) go in http.proxy's URL.
. /clients/lib.sh
export HOME=/tmp GIT_TERMINAL_PROMPT=0
via() { # the proxy URL, then git's arguments
  _p="$1"
  shift
  git -c http.proxy="$_p" -c http.sslCAInfo=/fixtures/pki/ca.pem "$@"
}
clone() { # the proxy URL, then the origin
  rm -rf /tmp/clone && via "$1" clone -q "https://$2/git/matrix.git" /tmp/clone \
    && cat /tmp/clone/README
}
case "$PASS" in
edge | chained)
  attempt "clone listed" ok 'eggrd-matrix listed: cloned' clone "$PROXY" listed.example
  attempt "clone unlisted" refused '403' clone "$PROXY" unlisted.example
  ;;
auth)
  attempt "clone listed, credentials in http.proxy" ok 'eggrd-matrix listed: cloned' \
    clone "$(creds_in "$CREDS")" listed.example
  attempt "clone listed, no credentials" refused '407' clone "$PROXY" listed.example
  attempt "clone listed, a wrong password" refused '407' \
    clone "$(creds_in "${CREDS%%:*}:wrong-password")" listed.example
  attempt "clone unlisted, credentials" refused '403' \
    clone "$(creds_in "$CREDS")" unlisted.example
  ;;
esac

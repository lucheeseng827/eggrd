#!/bin/sh
# curl: the proxy from the environment (compose.yaml): HTTPS_PROXY for https://, and the
# lowercase http_proxy for http:// (curl ignores HTTP_PROXY: a CGI request header can set it,
# "httpoxy"). The CA from CURL_CA_BUNDLE. Credentials (the auth pass) go in the proxy URL.
. /clients/lib.sh
case "$PASS" in
edge)
  attempt "https listed" ok 'eggrd-matrix listed' curl -sS --fail https://listed.example/hello.txt
  # A HEAD of a fixture, then a GET on the same tunnel (curl keeps it): a HEAD answered with a
  # body would leave bytes that curl reads as the GET's answer. Checks the origin as much as eggrd.
  attempt "https listed, HEAD then GET on one tunnel" ok '^eggrd-matrix listed' \
    curl -sS --fail --head https://listed.example/simple/eggrd-matrix-pkg/index.html \
    --next -sS --fail https://listed.example/hello.txt
  attempt "http listed (absolute-form)" ok 'eggrd-matrix listed' \
    curl -sS --fail http://listed.example/hello.txt
  # Without --fail: curl fails a refused CONNECT on its own (exit 56), and says the proxy's status.
  # (With --fail it says "(22) The requested URL returned error: 403".)
  attempt "https unlisted" refused 'CONNECT tunnel failed, response 403' \
    curl -sS https://unlisted.example/hello.txt
  # A forwarded request's 403 is an HTTP answer: --fail makes it an error.
  attempt "http unlisted" refused 'returned error: 403' \
    curl -sS --fail http://unlisted.example/hello.txt
  # No way round the proxy: the client's network has no route to the origin.
  attempt "listed, without the proxy" refused 'resolve|connect|timed out' \
    curl -sS --fail --noproxy '*' --max-time 3 https://listed.example/hello.txt
  ;;
auth)
  # curl sends the URL's credentials with its first request (Basic, unasked).
  with() { # user:password, then curl's arguments
    _u="$(creds_in "$1")"
    shift
    env HTTPS_PROXY="$_u" http_proxy="$_u" curl "$@"
  }
  attempt "https listed, credentials in the proxy URL" ok 'eggrd-matrix listed' \
    with "$CREDS" -sS --fail https://listed.example/hello.txt
  attempt "http listed (absolute-form), credentials" ok 'eggrd-matrix listed' \
    with "$CREDS" -sS --fail http://listed.example/hello.txt
  attempt "https listed, no credentials" refused 'CONNECT tunnel failed, response 407' \
    curl -sS https://listed.example/hello.txt
  attempt "https listed, a wrong password" refused 'CONNECT tunnel failed, response 407' \
    with "${CREDS%%:*}:wrong-password" -sS https://listed.example/hello.txt
  attempt "https unlisted, credentials" refused 'CONNECT tunnel failed, response 403' \
    with "$CREDS" -sS https://unlisted.example/hello.txt
  ;;
chained)
  attempt "https listed" ok 'eggrd-matrix listed' curl -sS --fail https://listed.example/hello.txt
  attempt "http listed (absolute-form)" ok 'eggrd-matrix listed' \
    curl -sS --fail http://listed.example/hello.txt
  attempt "https unlisted" refused 'CONNECT tunnel failed, response 403' \
    curl -sS https://unlisted.example/hello.txt
  attempt "http unlisted" refused 'returned error: 403' \
    curl -sS --fail http://unlisted.example/hello.txt
  # eggrd allows listed.example:80 and asks Squid, which refuses a CONNECT to any port but 443
  # (config/squid.conf): eggrd answers 403, reason parent-refused.
  attempt "CONNECT listed:80, refused by Squid" refused 'CONNECT tunnel failed, response 403' \
    curl -sS --proxytunnel http://listed.example/hello.txt
  ;;
v6)
  attempt "https listed over IPv6" ok 'eggrd-matrix listed' \
    curl -sS --fail https://listed.example/hello.txt
  attempt "https unlisted over IPv6" refused 'CONNECT tunnel failed, response 403' \
    curl -sS https://unlisted.example/hello.txt
  ;;
esac

#!/usr/bin/env bash
# Smoke test for the Cloudflare reference: edgeguard.toml as shipped, behind nginx standing in for
# Cloudflare (sim/cloudflare.conf). Only test-only changes to the config: the throwaway PKI's
# paths and names, the app's address, and the stand-in's address added to the ranges.
#   1. Through the stand-in: the visitor's address, the headers, 421 for a name not served, the
#      WAF, per-visitor login limits, `edgeguard check`.
#   2. The origin's address, reached directly: no certificate, another zone's certificate, and
#      the right certificate from an address that is not a forwarder.
#   3. update-ranges.sh on the live file: the block is rewritten, the mode kept, eggrd reloads
#      and stops believing the stand-in's X-Forwarded-For.
# Needs an eggrd 0.8 image (trusted_forwarder_names is new in 0.8): EGGRD_IMAGE=<image> ./smoke.sh.
# Docker or Podman. No network beyond pulling images. KEEP=1 leaves the containers up.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../tools/smoke-lib.sh"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E="$(engine)"
case "$EGGRD_IMAGE" in *:0.[0-7].*) die "needs eggrd 0.8 or later (trusted_forwarder_names); set EGGRD_IMAGE" ;; esac
NET=egref-cf SUBNET=10.231.79.0/24 ORIGIN_IP=10.231.79.12 CF_IP=10.231.79.10
# Another address in the ranges with no proxy on it: the probes "from a Cloudflare address".
CF2_IP=10.231.79.11 ATTACKER_IP=10.231.79.20 V1_IP=10.231.79.30 V2_IP=10.231.79.31
HOST=app.example.test
CONTAINERS=(egref-cf-origin egref-cf-cf egref-cf-app)
VOL=egref-cf-config

WORK="$(mktemp -d)"; chmod 755 "$WORK"   # the edge runs as uid 65532 and reads its config from here
cleanup() {
  if [ "${KEEP:-0}" = 1 ]; then note "KEEP=1: containers egref-cf-* left up"; return; fi
  "$E" rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 || true
  "$E" network rm "$NET" >/dev/null 2>&1 || true
  "$E" volume rm "$VOL" >/dev/null 2>&1 || true
  rm -rf "$WORK" || true
}
trap cleanup EXIT

step "test PKI (throwaway, never committed)"
"$REF_DIR/tools/mkpki.sh" "$WORK/pki" >/dev/null && pass "made $WORK/pki"

step "validate"
# The config with the PKI's names: server.pem for the origin, lb-ca / lb.pem as the origin-pull CA
# and certificate, the app at app:8000, and the stand-in's /31 (CF_IP, CF2_IP) inside the ranges block.
sed -e 's#^cert_path = .*#cert_path = "/etc/eggrd/pki/server.pem"#' \
    -e 's#^key_path = .*#key_path = "/etc/eggrd/pki/server.key"#' \
    -e 's#^ca_path = .*#ca_path = "/etc/eggrd/pki/lb-ca.pem"#' \
    -e 's#^trusted_forwarder_names = .*#trusted_forwarder_names = ["lb.example.internal"]#' \
    -e "s#^allowed_hosts = .*#allowed_hosts = [\"$HOST\"]#" \
    -e 's#^upstream = .*#upstream = "http://app:8000"#' \
    -e "s#^\]\$#  \"$CF_IP/31\",\n]#" \
    "$HERE/edgeguard.toml" > "$WORK/edgeguard.toml"
grep -q "\"$CF_IP/31\"" "$WORK/edgeguard.toml" || die "could not add the stand-in to trusted_forwarders"
DOCTOR_ARGS=(-v "$(hostpath "$WORK/pki"):/etc/eggrd/pki:ro")
doctor "$WORK"

step "run: nginx as Cloudflare, eggrd as the origin"
"$E" rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 || true
"$E" network rm "$NET" >/dev/null 2>&1 || true
"$E" volume rm "$VOL" >/dev/null 2>&1 || true
"$E" network create --subnet "$SUBNET" "$NET" >/dev/null
# The config lives in a volume, not a bind mount, so update-ranges.sh's rename reaches eggrd's
# file watcher on every host.
"$E" volume create "$VOL" >/dev/null
"$E" run --rm -v "$VOL:/cfg" -v "$(hostpath "$WORK"):/src:ro" -v "$(hostpath "$HERE"):/ref:ro" \
  docker.io/library/alpine:3.21 sh -c 'cp /src/edgeguard.toml /ref/update-ranges.sh /cfg/ && chown 65532:65532 /cfg/edgeguard.toml && chmod 644 /cfg/edgeguard.toml'
"$E" run -d --name egref-cf-app --network "$NET" --network-alias app --read-only --cap-drop ALL \
  --user 65532:65532 docker.io/traefik/whoami:v1.10.3 --port 8000 >/dev/null
"$E" run -d --name egref-cf-origin --network "$NET" --ip "$ORIGIN_IP" --network-alias origin \
  --read-only --tmpfs /tmp --user 65532:65532 --cap-drop ALL --cap-add NET_BIND_SERVICE \
  -v "$VOL:/cfg" -v "$(hostpath "$WORK/pki"):/etc/eggrd/pki:ro" \
  "$EGGRD_IMAGE" --config /cfg/edgeguard.toml >/dev/null
"$E" run -d --name egref-cf-cf --network "$NET" --ip "$CF_IP" \
  -v "$(hostpath "$HERE/sim/cloudflare.conf"):/etc/nginx/nginx.conf:ro" -v "$(hostpath "$WORK/pki"):/pki:ro" \
  docker.io/library/nginx:1.27-alpine >/dev/null

# at <ip> <curl args...>: curl from a container at <ip>, PKI at /pki. Prints headers, body, code.
at() { local ip="$1"; shift; "$E" run --rm --network "$NET" --ip "$ip" -v "$(hostpath "$WORK/pki"):/pki:ro" \
  docker.io/curlimages/curl:8.11.1 -s -i --max-time 10 -w '\ncode=%{http_code}' "$@" 2>/dev/null || true; }
via()    { local ip="$1"; shift; at "$ip" --cacert /pki/ca.pem --resolve "$HOST:443:$CF_IP" "$@"; }
direct() { local ip="$1"; shift; at "$ip" --cacert /pki/ca.pem --resolve "$HOST:443:$ORIGIN_IP" "$@"; }
codeof() { printf '%s' "$1" | tail -1 | sed 's/^code=//'; }
realip() { printf '%s' "$1" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-real-ip" {print $2}' | tail -1; }
waited=0; until [ "$(codeof "$(via "$V1_IP" "https://$HOST/")")" = 200 ]; do
  [ "$waited" -ge 30 ] && { "$E" logs egref-cf-origin 2>&1 | tail -20; die "the stand-in never got a 200"; }
  sleep 2; waited=$((waited + 2)); done

step "through the stand-in"
R="$(via "$V1_IP" "https://$HOST/")"
check "a visitor through the stand-in" 200 "$(codeof "$R")"
check "the app gets the visitor's address in X-Real-IP" "$V1_IP" "$(realip "$R")"
check_has "CF-Connecting-IP reaches the app unchanged" "Cf-Connecting-Ip: $V1_IP" "$R"
check "an X-Forwarded-For the visitor wrote is not the client" "$V1_IP" "$(realip "$(via "$V1_IP" -H 'X-Forwarded-For: 198.51.100.7' "https://$HOST/")")"
check_has "HSTS" "strict-transport-security: max-age" "$R"
check_has "the CSP" "content-security-policy: default-src 'self'" "$R"
check_has "X-Frame-Options" "x-frame-options: DENY" "$R"
check "a name the zone sends but the config does not serve -> 421" 421 \
  "$(codeof "$(at "$V1_IP" -k --resolve "other.example.test:443:$CF_IP" https://other.example.test/)")"
check "the WAF refuses SQL injection -> 403" 403 "$(codeof "$(via "$V1_IP" "https://$HOST/?id=1%27%20OR%201=1--")")"
codes=""; for _ in 1 2 3 4 5; do codes="$codes $(codeof "$(via "$V1_IP" -X POST "https://$HOST/api/login")")"; done
check_has "the login limit (5/min, burst 3) reaches the visitor:$codes" 429 "$codes"
check "another visitor has its own login bucket" 200 "$(codeof "$(via "$V2_IP" -X POST "https://$HOST/api/login")")"
check "plain HTTP at the stand-in redirects" 301 "$(codeof "$(at "$V1_IP" "http://$CF_IP/")")"
OUT="$("$E" run --rm --network "$NET" --add-host "$HOST:$CF_IP" -v "$(hostpath "$WORK/pki"):/pki:ro" \
  "$EGGRD_IMAGE" check "https://$HOST" --ca /pki/ca.pem 2>&1)" && rc=0 || rc=$?
check "edgeguard check through the stand-in exits 0" 0 "$rc"
check_has "edgeguard check grades it A" "grade    A" "$OUT"

step "the origin's address, reached directly"
check "no client certificate: the handshake is refused" 000 "$(codeof "$(direct "$ATTACKER_IP" "https://$HOST/")")"
check "another zone's certificate: refused" 000 "$(codeof "$(direct "$ATTACKER_IP" --cert /pki/rogue.pem --key /pki/rogue.key "https://$HOST/")")"
check "a Cloudflare address without the certificate: refused" 000 "$(codeof "$(direct "$CF2_IP" "https://$HOST/")")"
check "the README's curl check prints 000" 000 "$(codeof "$(at "$ATTACKER_IP" -k -H "Host: $HOST" "https://$ORIGIN_IP/")")"
R="$(direct "$ATTACKER_IP" --cert /pki/lb.pem --key /pki/lb.key -H 'X-Forwarded-For: 198.51.100.7' "https://$HOST/")"
check "the right certificate from an address that is not a forwarder: its X-Forwarded-For is not believed" "$ATTACKER_IP" "$(realip "$R")"
R="$(direct "$CF2_IP" --cert /pki/lb.pem --key /pki/lb.key -H 'X-Forwarded-For: 198.51.100.7' "https://$HOST/")"
check "both locks hold (forwarder address and certificate): believed" 198.51.100.7 "$(realip "$R")"
check "the admin port is not reachable from the network" 000 "$(codeof "$(at "$ATTACKER_IP" "http://$ORIGIN_IP:9090/__edgeguard/health")")"

step "update-ranges.sh on the live file"
# Cloudflare's lists as files (the shipped config's own ranges), so no network is needed: the
# rewrite drops the stand-in's /32.
OUT="$("$E" run --rm -v "$VOL:/cfg" docker.io/library/alpine:3.21 sh -c '
  cd /cfg
  sed -n "/BEGIN cloudflare-ranges/,/END cloudflare-ranges/p" edgeguard.toml | grep -oE "[0-9.]+/[0-9]+" | grep -v "^10\." > v4
  sed -n "/BEGIN cloudflare-ranges/,/END cloudflare-ranges/p" edgeguard.toml | grep -oE "[0-9a-f:]+::/[0-9]+" > v6
  chmod 640 edgeguard.toml
  CF_IPS_V4_URL=file:///cfg/v4 CF_IPS_V6_URL=file:///cfg/v6 sh update-ranges.sh edgeguard.toml | tail -1
  rm -f v4 v6; stat -c %a edgeguard.toml; grep -c "10.231.79.10" edgeguard.toml || true' 2>&1)"
check_has "the script rewrote the file" "wrote edgeguard.toml" "$OUT"
check "the mode is kept" "640 0" "$(printf '%s' "$OUT" | tail -2 | tr '\n' ' ' | sed 's/ $//')"
waited=0; until [ "$(realip "$(via "$V1_IP" "https://$HOST/")")" = "$CF_IP" ] || [ "$waited" -ge 20 ]; do sleep 2; waited=$((waited + 2)); done
check "eggrd reloaded: the stand-in's X-Forwarded-For is no longer believed" "$CF_IP" "$(realip "$(via "$V1_IP" "https://$HOST/")")"
check "and the stand-in still gets through (the certificate lock is separate)" 200 "$(codeof "$(via "$V1_IP" "https://$HOST/")")"

summary

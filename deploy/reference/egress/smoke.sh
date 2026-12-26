#!/usr/bin/env bash
# Smoke test for the egress reference: the config passes doctor, the stack comes up, a workload
# reaches the listed origin through eggrd with CONNECT and with absolute-form http://, and nothing
# else: an unlisted name, an unlisted port, a listed name that resolves to a private address or to
# the cloud metadata address, and addresses in no list are refused with their X-Eggrd-Egress
# reason; the workload has no route around eggrd, and cannot reach its admin listener; /metrics
# shows each of these in the egress series. Local origins only: nothing leaves the machine.
# Docker or Podman.
#
#   EGGRD_IMAGE=eggrd:dev ./smoke.sh      # an image built from this tree: docker build -t eggrd:dev .
#   KEEP=1 …                              # leave the stack running afterwards
#   FORCE=1 …                             # take down a stack of the same project name first (one
#                                         # kept with KEEP=1, or another run's)
#
# eggrd 0.8 is not released yet, so EGGRD_IMAGE is required (smoke-lib's default is 0.7.0, which
# has no egress mode). The stack's networks have fixed subnets, so one runs at a time: a stack of
# the project already there is refused, not removed, unless FORCE=1; the run takes down only the
# stack it started.
if [ -z "${EGGRD_IMAGE:-}" ]; then
  echo "smoke.sh: set EGGRD_IMAGE to an eggrd 0.8 image (in the crate root: docker build -t eggrd:dev .)" >&2
  exit 2
fi
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../tools/smoke-lib.sh"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"
export EGGRD_IMAGE
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-egref-egress}"
METRICS="http://edge:9090/__edgeguard/metrics"
STARTED=0
# A teardown that leaves the stack behind fails the run (exit 3 when the checks had passed): the
# verdict above it stands, but the next run would be refused, and CI would not see why.
cleanup() {
  local rc=$? out
  # Only a stack this run started: never one of the same name it found.
  [ "$STARTED" = 1 ] || return 0
  if [ "${KEEP:-0}" = 1 ]; then
    note "KEEP=1: stack $COMPOSE_PROJECT_NAME left running (compose exec ops curl -s $METRICS); FORCE=1 on the next run removes it"
    return 0
  fi
  out="$(compose down -v --remove-orphans 2>&1)" || printf '%s\n' "$out" | sed 's/^/    /'
  if [ -n "$(existing)" ]; then
    printf '%sTEARDOWN FAILED%s the stack %s is left behind (the verdict above stands); take it down with `compose -p %s down -v`\n' \
      "$_R$_B" "$_O" "$COMPOSE_PROJECT_NAME" "$COMPOSE_PROJECT_NAME" >&2
    [ "$rc" -ne 0 ] || exit 3
  fi
}
trap cleanup EXIT
# Containers or networks of this project already there: a kept stack, or another run's.
existing() {
  local label="label=com.docker.compose.project=$COMPOSE_PROJECT_NAME"
  { "$(engine)" ps -aq --filter "$label"; "$(engine)" network ls -q --filter "$label"; } 2>/dev/null
}

# curl in the workload, or in "ops" (where Prometheus would be). Its output (and curl's own
# error, on stderr) whatever it exits with.
in_client() { compose exec -T client curl -sS --max-time 5 "$@" 2>&1 || true; }
in_ops() { compose exec -T ops curl -sS --max-time 5 "$@" 2>&1 || true; }
# The proxy's answer head for a request through it: -D - prints a CONNECT's answer too.
through() { in_client -o /dev/null -D - "$@"; }

step "config"
doctor "$HERE/config"

step "up"
if [ -n "$(existing)" ]; then
  [ "${FORCE:-0}" = 1 ] || die "a stack of project $COMPOSE_PROJECT_NAME already exists (one kept with KEEP=1, or another run's): take it down with \`compose -p $COMPOSE_PROJECT_NAME down -v\`, or run with FORCE=1 to have it taken down"
  note "FORCE=1: taking down the existing stack $COMPOSE_PROJECT_NAME"
  out="$(compose down -v --remove-orphans 2>&1)" || printf '%s\n' "$out" | sed 's/^/    /'
  [ -z "$(existing)" ] || die "FORCE=1: the stack $COMPOSE_PROJECT_NAME is still there after \`compose down\` (its output is above); take it down by hand"
fi
STARTED=1
# A stack that did not start fails here, with compose's own words, not as a timeout below.
if ! up="$(compose up -d 2>&1)"; then
  printf '%s\n' "$up" | sed 's/^/    /'
  die "compose up failed (its output is above)"
fi
ready=""
for _ in $(seq 1 45); do
  ready="$(in_ops -o /dev/null -w 'code=%{http_code}' http://edge:9090/__edgeguard/ready)"
  case "$ready" in *code=200*) break ;; esac
  sleep 2
done
check_has "edge ready, on its admin listener, from ops" "code=200" "$ready"

step "the listed origin, through eggrd"
R="$(in_client -p -x http://edge:3128 http://listed.example:8000/)"
check_has "CONNECT listed.example:8000 reaches it" "Name: listed" "$R"
R="$(in_client -x http://edge:3128 http://listed.example:8000/path)"
check_has "absolute-form http://listed.example:8000/ reaches it" "Name: listed" "$R"
check_has "and the origin sees eggrd's Via" "Via: 1.1 eggrd" "$R"
check_has "and the URL's Host" "Host: listed.example:8000" "$R"

step "everything else, refused with its reason"
refused() { # what reason curl-args...
  local what="$1" reason="$2" h; shift 2
  h="$(through "$@")"
  check_has "$what: 403" "HTTP/1.1 403" "$h"
  check_has "$what: X-Eggrd-Egress: $reason" "x-eggrd-egress: $reason" "$h"
}
refused "an unlisted name (absolute-form)" not-listed -x http://edge:3128 http://other.example:8000/
refused "an unlisted name (CONNECT)" not-listed -p -x http://edge:3128 http://other.example:8000/
refused "a listed name on an unlisted port" port -p -x http://edge:3128 http://listed.example:9999/
refused "a listed name resolving to a private address (CONNECT)" private-address -p -x http://edge:3128 http://inside.example:8000/
refused "a listed name resolving to a private address (absolute-form)" private-address -x http://edge:3128 http://inside.example:8000/
refused "a listed name pointed at 169.254.169.254" private-address -p -x http://edge:3128 http://metadata.example:8000/
refused "169.254.169.254 itself" not-listed -p -x http://edge:3128 http://169.254.169.254:80/
refused "a private address in no list" not-listed -p -x http://edge:3128 http://10.233.21.11:8000/

step "no way around it"
# curl ran in the workload and got no HTTP answer at all (000), not merely no 200.
R="$(in_client --noproxy '*' --max-time 3 -o /dev/null -w 'code=%{http_code}' http://10.233.21.10:8000/)"
check_has "the workload has no route to the origin itself" "code=000" "$R"
R="$(in_client --noproxy '*' --max-time 3 -o /dev/null -w 'code=%{http_code}' "$METRICS")"
check_has "nor to eggrd's admin listener" "code=000" "$R"
# eggrd's public listener binds every address, so the workload reaches it; its upstream is
# eggrd's own egress listener, which answers a forwarded (origin-form) request 405 and never
# with an origin.
R="$(in_client --noproxy '*' --max-time 3 -H 'Host: edge.example.test' -w 'code=%{http_code}' http://edge:8080/)"
check_has "eggrd's public listener leads nowhere" "code=405" "$R"
check_lacks "and gives it no origin" "Name: listed" "$R"

step "/metrics: the egress series"
# A tunnel is counted when it closes, an instant after curl has its answer.
M=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  M="$(in_ops "$METRICS")"
  grep -q 'edgeguard_egress_tunnels_open 0' <<< "$M" && grep -q 'outcome="ok",reason="none"} 2' <<< "$M" && break
  sleep 1
done
check_has "the CONNECT and the forwarded request: ok" 'edgeguard_egress_requests_total{outcome="ok",reason="none"} 2' "$M"
check_has "refused: not-listed" 'edgeguard_egress_requests_total{outcome="egress_denied",reason="not-listed"} 4' "$M"
check_has "refused: private-address" 'edgeguard_egress_requests_total{outcome="egress_denied",reason="private-address"} 3' "$M"
check_has "refused: port" 'edgeguard_egress_requests_total{outcome="egress_denied",reason="port"} 1' "$M"
check_has "no tunnel left open" 'edgeguard_egress_tunnels_open 0' "$M"
check_has "bytes counted" 'edgeguard_egress_bytes_total{direction="down"}' "$M"
check_lacks "no bytes series of 0 down" 'edgeguard_egress_bytes_total{direction="down"} 0' "$M"
check_has "the listed destination has its series" 'edgeguard_egress_destination_requests_total{destination="listed.example:8000"} 2' "$M"
check_lacks "an unlisted name has none" 'destination="other.example' "$M"
printf '%s\n' "$M" | grep '^edgeguard_egress_' | sed 's/^/    /'

summary

#!/usr/bin/env bash
# The egress client matrix (docs/EGRESS-MODE.md §4.2, I2): curl, git, pip, npm, go, Java 21's
# HttpClient, Python requests, Node undici and Chromium (Playwright), each in its own container,
# through eggrd's [egress] listener. Each must reach the listed origin, and be refused on the
# unlisted one in under REFUSE_LIMIT seconds (5): a refusal is an answer, never a hang. Prints a
# pass/fail table, and exits non-zero on any FAIL. Local origins only: nothing leaves the
# machine, though building the three client images in images/ pulls from PyPI, npm and Ubuntu.
# Docker or Podman.
#
# Each client runs once per pass, each pass through an eggrd of its own (compose.yaml):
#   edge     every client and every case (config/edgeguard.toml)
#   auth     `auth = "basic"` (I3): curl, git and pip with credentials in the proxy URL, Chromium
#            in Playwright's proxy settings; each also without them and with a wrong password
#            (407), and with them to the unlisted origin (403)
#   chained  eggrd with Squid 6.13 as `egress.parent` (I4): every client again; Squid's access
#            log must name listed.example only, from eggrd only
#   v6       curl over IPv6 both ways (compose.ipv6.yaml): only with IPV6=1
#
#   EGGRD_IMAGE=eggrd:dev ./matrix.sh    # an image built from this tree: docker build -t eggrd:dev .
#   CLIENTS="curl git" …                 # only these (default: all, in the order below)
#   PASSES="edge auth" …                 # only these passes (default: edge auth chained, and v6
#                                        # with IPV6=1)
#   IPV6=1 …                             # add the IPv6 pass: needs IPv6 on user networks and
#                                        # IPv6-only networks (Docker 28 or later)
#   SKIP_BUILD=1 …                       # use the eggrd-matrix-*:local images already built
#   KEEP=1 …                             # leave the stack running afterwards
#   FORCE=1 …                            # take down a stack of the same project name first
#   LOGS=dir …                           # keep each client's output (<client>.out for the edge
#                                        # pass, <pass>-<client>.out for the others), each eggrd's
#                                        # log, Squid's access log and every service's log
#                                        # (compose.log) there (default: a temporary directory,
#                                        # removed at the end)
#
# The stack's networks have fixed subnets, so one runs at a time: a stack of the project already
# there is refused, not removed, unless FORCE=1; the run takes down only the stack it started.
# The built images are kept for the next run (`<engine> rmi eggrd-matrix-requests:local
# eggrd-matrix-undici:local eggrd-matrix-playwright:local` removes them).
if [ -z "${EGGRD_IMAGE:-}" ]; then
  echo "matrix.sh: set EGGRD_IMAGE to an eggrd 0.8 image (in the crate root: docker build -t eggrd:dev .)" >&2
  exit 2
fi
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../../tools/smoke-lib.sh"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"
export EGGRD_IMAGE
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-egref-egress-matrix}"
ALL="curl git pip npm go java requests undici chromium"
CLIENTS="${CLIENTS:-$ALL}"
IPV6="${IPV6:-0}"
if [ "$IPV6" = 1 ]; then
  # Joined with ':', which Compose splits on Windows too only when told to.
  export COMPOSE_FILE="compose.yaml:compose.ipv6.yaml" COMPOSE_PATH_SEPARATOR=:
  PASSES="${PASSES:-edge auth chained v6}"
else
  PASSES="${PASSES:-edge auth chained}"
fi
# The auth pass's user and password (config/edgeguard-auth.toml holds its hash). TEST ONLY.
CREDS="matrix:matrix-secret"
# Each client's address on "workloads" (compose.yaml), so eggrd's records are read per client;
# the v6 pass's curl is at its own address (compose.ipv6.yaml).
ADDRS="curl=10.233.30.11 git=10.233.30.12 pip=10.233.30.13 npm=10.233.30.14 go=10.233.30.15
java=10.233.30.16 requests=10.233.30.17 undici=10.233.30.18 chromium=10.233.30.19"
addr() { # pass client
  if [ "$1" = v6 ]; then echo "fd0e:66:30::11"; return; fi
  tr ' ' '\n' <<< "$ADDRS" | awk -F= -v c="$2" '$1 == c { print $2 }'
}
# Per pass and client: the cases it must report, how many refusals of each kind eggrd must have
# logged from its address, at least: 403 not-listed for unlisted.example; 407 (the auth pass);
# 403 parent-refused, Squid's refusal (the chained pass); and how many of its requests to
# listed.example eggrd must have passed on, at least: one per listed case (curl's HEAD then GET
# is one tunnel). A case that never reaches eggrd, as curl's without the proxy, is not counted;
# retries and preconnects add more. A client with no line for a pass is not run in it.
#   pass     client   cases  not-listed  407  parent-refused  listed
EXPECT="
edge     curl      6  2  0  0  3
edge     git       2  1  0  0  1
edge     pip       3  2  0  0  1
edge     npm       2  1  0  0  1
edge     go        2  1  0  0  1
edge     java      3  1  0  0  2
edge     requests  2  1  0  0  1
edge     undici    2  1  0  0  1
edge     chromium  4  2  0  0  2
auth     curl      5  1  2  0  2
auth     git       4  1  2  0  1
auth     pip       4  1  2  0  1
auth     chromium  4  1  2  0  1
chained  curl      5  2  0  1  2
chained  git       2  1  0  0  1
chained  pip       2  1  0  0  1
chained  npm       2  1  0  0  1
chained  go        2  1  0  0  1
chained  java      3  1  0  0  2
chained  requests  2  1  0  0  1
chained  undici    2  1  0  0  1
chained  chromium  2  1  0  0  1
v6       curl      2  1  0  0  1
"
expect() { # pass client field (3 cases, 4 not-listed, 5 407s, 6 parent-refused, 7 listed)
  awk -v p="$1" -v c="$2" -v f="$3" '$1 == p && $2 == c { print $f }' <<< "$EXPECT"
}
# Each pass's eggrd (its compose service) and its proxy URL.
edge_of() {
  case "$1" in edge) echo edge ;; auth) echo edge-auth ;; chained) echo edge-chained ;; v6) echo edge-v6 ;; esac
}
proxy_of() {
  case "$1" in v6) echo "http://[fd0e:66:30::2]:3128" ;; *) echo "http://$(edge_of "$1"):3128" ;; esac
}
for p in $PASSES; do
  case " edge auth chained v6 " in *" $p "*) ;; *) die "no pass $p (the passes: edge auth chained v6)" ;; esac
  [ "$p" != v6 ] || [ "$IPV6" = 1 ] || die "the v6 pass needs IPV6=1 (compose.ipv6.yaml)"
done
for c in $CLIENTS; do
  case " $ALL " in *" $c "*) ;; *) die "no client $c (the clients: $ALL)" ;; esac
done
# A selection with no case at all (CLIENTS=npm PASSES=auth) would pass on nothing.
selected=0
for p in $PASSES; do
  for c in $CLIENTS; do [ -z "$(expect "$p" "$c" 3)" ] || selected=$((selected + 1)); done
done
[ "$selected" -gt 0 ] || die "no client of CLIENTS=\"$CLIENTS\" runs in PASSES=\"$PASSES\" (EXPECT in this file says which do)"
# Every profile, so `down` removes the one-shot and client containers too.
mcompose() { compose --profile setup --profile clients "$@"; }
if [ -n "${LOGS:-}" ]; then
  mkdir -p "$LOGS" || die "cannot make LOGS=$LOGS"
  KEEP_LOGS=1
else
  LOGS="$(mktemp -d)"
  KEEP_LOGS=0
fi
STARTED=0
# A teardown that leaves the stack behind fails the run (exit 3 when the checks had passed): the
# verdict above it stands, but the next run would be refused, and CI would not see why.
cleanup() {
  local rc=$? out
  [ "$KEEP_LOGS" = 1 ] || rm -rf "$LOGS"
  [ "$STARTED" = 1 ] || return 0
  # Every service's log before the stack goes, so a failed run can be read afterwards.
  [ "$KEEP_LOGS" = 0 ] || mcompose logs --no-color --timestamps > "$LOGS/compose.log" 2>&1 || true
  if [ "${KEEP:-0}" = 1 ]; then
    note "KEEP=1: stack $COMPOSE_PROJECT_NAME left running; FORCE=1 on the next run removes it"
    return 0
  fi
  take_down
  if [ -n "$(existing)" ]; then
    printf '%sTEARDOWN FAILED%s the stack %s is left behind (the verdict above stands); take it down with `compose -p %s down -v`\n' \
      "$_R$_B" "$_O" "$COMPOSE_PROJECT_NAME" "$COMPOSE_PROJECT_NAME" >&2
    [ "$rc" -ne 0 ] || exit 3
  fi
}
trap cleanup EXIT
existing() {
  local label="label=com.docker.compose.project=$COMPOSE_PROJECT_NAME"
  { "$(engine)" ps -aq --filter "$label"; "$(engine)" network ls -q --filter "$label"; } 2>/dev/null
}
# Down, then the project's networks this run's compose files do not name (a kept IPv6 stack's,
# under IPV6=0).
take_down() {
  local out label="label=com.docker.compose.project=$COMPOSE_PROJECT_NAME"
  out="$(mcompose down -v --remove-orphans 2>&1)" || printf '%s\n' "$out" | sed 's/^/    /'
  "$(engine)" network ls -q --filter "$label" 2>/dev/null | while read -r n; do
    "$(engine)" network rm "$n" >/dev/null 2>&1 || true
  done
}
# A one-off container of a service, its output whatever it exits with.
run_service() { mcompose run --rm --no-deps -T "$@" 2>&1 || true; }

step "config"
# Every eggrd's, the IPv6 one's too: doctor needs no IPv6. config/ is also mounted where the
# eggrds see it, so a file a config names by that path (a parent's CA) is there for doctor too.
DOCTOR_ARGS=(-v "$(hostpath "$HERE/config"):/etc/edgeguard:ro")
for f in edgeguard.toml edgeguard-auth.toml edgeguard-chained.toml edgeguard-v6.toml; do
  doctor "$HERE/config" "$f"
done

step "client images"
for img in requests undici playwright; do
  if [ "${SKIP_BUILD:-0}" = 1 ]; then
    "$(engine)" image inspect "eggrd-matrix-$img:local" >/dev/null 2>&1 \
      || die "SKIP_BUILD=1, but eggrd-matrix-$img:local is not built"
    note "eggrd-matrix-$img:local (already built)"
    continue
  fi
  if out="$("$(engine)" build -q -t "eggrd-matrix-$img:local" -f "images/$img/Containerfile" "images/$img" 2>&1)"; then
    pass "built eggrd-matrix-$img:local"
  else
    printf '%s\n' "$out" | tail -20 | sed 's/^/    /'
    die "building images/$img failed"
  fi
done

step "up"
if [ -n "$(existing)" ]; then
  [ "${FORCE:-0}" = 1 ] || die "a stack of project $COMPOSE_PROJECT_NAME already exists (one kept with KEEP=1, or another run's): take it down with \`compose -p $COMPOSE_PROJECT_NAME down -v\`, or run with FORCE=1 to have it taken down"
  note "FORCE=1: taking down the existing stack $COMPOSE_PROJECT_NAME"
  take_down
  [ -z "$(existing)" ] || die "FORCE=1: the stack $COMPOSE_PROJECT_NAME is still there after \`compose down\` (its output is above); take it down by hand"
fi
STARTED=1
for s in pki gitrepo packages; do
  out="$(mcompose run --rm -T "$s" 2>&1)" || { printf '%s\n' "$out" | sed 's/^/    /'; die "setup step $s failed"; }
  pass "fixtures: $(printf '%s' "$out" | tail -1)"
done
# The origins, and each pass's eggrd (the chained one's parent, Squid, with it).
services="listed unlisted"
for p in $PASSES; do
  case "$p" in
    chained) services+=" edge-chained squid" ;;
    v6) services+=" edge-v6 listed-v6" ;;
    *) services+=" $(edge_of "$p")" ;;
  esac
done
# shellcheck disable=SC2086 # one argument per service
if ! up="$(compose up -d $services 2>&1)"; then
  printf '%s\n' "$up" | sed 's/^/    /'
  die "compose up failed (its output is above)"
fi
# Each pass's eggrd is ready when curl, through it, gets the listed origin's answer (with the
# credentials through edge-auth; through Squid too through edge-chained).
SKIP=""
skipped() { # log name: how many of its lines were written before its pass was ready
  tr ' ' '\n' <<< "$SKIP" | awk -F= -v k="$1" '$1 == k { n = $2 } END { print n + 0 }'
}
for p in $PASSES; do
  svc=curl proxy="$(proxy_of "$p")"
  [ "$p" != v6 ] || svc=curl-v6
  [ "$p" != auth ] || proxy="http://$CREDS@${proxy#http://}"
  ready=""
  for _ in $(seq 1 30); do
    ready="$(run_service -e HTTPS_PROXY="$proxy" --entrypoint curl "$svc" -sS --max-time 3 https://listed.example/hello.txt)"
    case "$ready" in *"eggrd-matrix listed"*) break ;; esac
    sleep 2
  done
  # A `case`, not check_has: Git for Windows' grep aborts on compose's output without
  # LC_ALL=C.UTF-8 (README), and an aborted grep must not read as eggrd not answering.
  case "$ready" in
    *"eggrd-matrix listed"*) pass "$(edge_of "$p") and the listed origin answer" ;;
    *) printf '%s\n' "$ready" | tail -20 | sed 's/^/    /'; fail "$(edge_of "$p") and the listed origin do not answer (curl's output is above)" ;;
  esac
  # The checks below read only what is logged after this: a probe that failed before Squid or
  # the origin was up is logged from curl's address, and is no client's refusal. Counted as the
  # files read later are written, stderr included (Podman's compose prints a notice there),
  # and never fatal: a Squid that did not start must not stop the run before its report.
  SKIP+=" $(edge_of "$p")=$( (compose logs --no-color "$(edge_of "$p")" 2>&1 || true) | wc -l | tr -d ' ')"
  if [ "$p" = chained ]; then
    SKIP+=" squid=$( (compose exec -T squid cat /var/log/squid/access.log 2>&1 || true) | wc -l | tr -d ' ')"
  fi
done

# A pass's eggrd's access records, counted per client: `records <service> <address=client>...`
# prints "<key> <count>" lines (and "other <client> <host> <reason>" for a refusal of a host that
# is neither origin). <client>-listed counts its requests to listed.example eggrd passed on with
# a 2xx (listed-ok all of them). Every refusal is put in one of: <client>-refused-unlisted (403 not-listed
# for unlisted.example), <client>-refused-auth (407 auth, for either origin),
# <client>-refused-parent (403 parent-refused for listed.example) or <client>-refused-otherwise;
# listed-refused counts listed.example refused for any reason but those two. The records are
# parsed as JSON (in the origins' Python image, already pulled: the host may have no jq), so
# neither field order nor a port can make a check pass with nothing matched.
records() {
  local svc="$1"
  shift
  compose logs --no-color "$svc" > "$LOGS/$svc.log" 2>&1 || true
  tail -n +$(($(skipped "$svc") + 1)) "$LOGS/$svc.log" \
    | "$(engine)" run --rm -i --network none docker.io/library/python:3.12.8-alpine3.21 \
    python -c '
import json, sys
clients = dict(a.split("=", 1) for a in sys.argv[1:])
n = {}
others = set()
def add(key):
    n[key] = n.get(key, 0) + 1
for line in sys.stdin:
    if "{" not in line:
        continue
    try:
        r = json.loads(line[line.index("{"):])
    except ValueError:
        continue
    r.update(r.get("fields") or {})  # a tracing JSON line may nest them
    if r.get("route") != "egress":
        continue
    add("egress")
    host = str(r.get("egress_destination") or "").rsplit(":", 1)[0].strip("[]")
    reason = r.get("egress_reason")
    status = r.get("status")
    who = clients.get(str(r.get("client_ip") or ""), "unknown")
    if not reason:
        if host == "listed.example" and isinstance(status, int) and 200 <= status < 300:
            add(who + "-listed")
            add("listed-ok")
        continue
    add(who + "-refused")
    if status == 403 and reason == "not-listed" and host == "unlisted.example":
        add(who + "-refused-unlisted")
    elif status == 407 and reason == "auth" and host in ("listed.example", "unlisted.example"):
        add(who + "-refused-auth")
    elif status == 403 and reason == "parent-refused" and host == "listed.example":
        add(who + "-refused-parent")
    elif status in (403, 407) and reason in ("not-listed", "auth") and host not in (
        "listed.example", "unlisted.example"):
        others.add((who, host, reason))
    else:
        add(who + "-refused-otherwise")
    if host == "listed.example" and reason not in ("auth", "parent-refused"):
        add("listed-refused")
for k, v in sorted(n.items()):
    print(k, v)
for who, host, reason in sorted(others):
    print("other", who, host, reason)
' "$@" 2>&1
}

RESULTS=""
for p in $PASSES; do
  svc_edge="$(edge_of "$p")"
  step "clients, pass $p (through $svc_edge)"
  ran=""
  for c in $CLIENTS; do
    want_cases="$(expect "$p" "$c" 3)"
    [ -n "$want_cases" ] || continue
    ran+=" $c"
    svc="$c" out_file="$LOGS/$c.out"
    [ "$p" != v6 ] || svc="$c-v6"
    [ "$p" = edge ] || out_file="$LOGS/$p-$c.out"
    rc=0
    out="$(mcompose run --rm --no-deps -T -e PASS="$p" -e PROXY="$(proxy_of "$p")" -e CREDS="$CREDS" "$svc" 2>&1)" || rc=$?
    printf '%s\n' "$out" > "$out_file"
    got="$(printf '%s\n' "$out" | grep '^RESULT|' || true)"
    RESULTS+="$got"$'\n'
    # Each case, and anything else the client said when one failed.
    printf '%s\n' "$got" | cut -d'|' -f2-5 | tr '|' ' ' | sed 's/^/    /' || true
    printf '%s\n' "$out" | sed -n '/^--- /,$p' | grep -v '^RESULT|' | sed 's/^/    /' || true
    # A client that stopped early (killed, out of memory) reports fewer cases, or exits non-zero:
    # a case it never ran must not read as passed.
    n="$(grep -c '^RESULT|' <<< "$got" || true)"
    if [ "$rc" -ne 0 ] || [ "${n:-0}" != "$want_cases" ]; then
      printf '%s\n' "$out" | tail -20 | sed 's/^/    /'
      fail "$c ($p): exited $rc with $n of its $want_cases cases (its output is above)"
    fi
  done
  if [ -z "$ran" ]; then
    note "no client of CLIENTS=\"$CLIENTS\" has a pass $p"
    continue
  fi

  step "the refusals were $svc_edge's"
  # Each client's refusals from its own address (compose.yaml), so one client's refusal cannot
  # stand in for another's: at least as many of each kind as its refused cases, and none of any
  # other kind; no listed.example refused but for the credentials or by Squid, and none from an
  # address of no client. And its listed requests: through this pass's eggrd, not another.
  addrs=""
  for c in $ran; do addrs+=" $(addr "$p" "$c")=$c"; done
  # shellcheck disable=SC2086 # one argument per address
  counts="$(records "$svc_edge" $addrs)" || { printf '%s\n' "$counts" | sed 's/^/    /'; fail "could not read $svc_edge's access records"; continue; }
  count() { awk -v k="$1" '$1 == k { print $2; f = 1 } END { if (!f) print 0 }' <<< "$counts"; }
  if [ "$(count egress)" -gt 0 ]; then pass "$svc_edge logged $(count egress) egress records"; else fail "$svc_edge logged no egress record"; fi
  for c in $ran; do
    a="$(addr "$p" "$c")"
    for kind in "unlisted 4 403 not-listed for unlisted.example" "auth 5 407 auth" "parent 6 403 parent-refused for listed.example"; do
      read -r key field what <<< "$kind"
      got="$(count "$c-refused-$key")" want="$(expect "$p" "$c" "$field")"
      if [ "$want" -gt 0 ] && [ "$got" -ge "$want" ]; then
        pass "$c ($a): $got refusals $what (at least $want)"
      elif [ "$want" -gt 0 ]; then
        fail "$c ($a): $got refusals $what (at least $want wanted)"
      elif [ "$got" -gt 0 ]; then
        fail "$c ($a): $got refusals $what (none wanted in this pass)"
      fi
    done
    bad="$(count "$c-refused-otherwise")"
    [ "$bad" = 0 ] || fail "$c ($a): $bad refusals of no kind this pass wants (in $LOGS/$svc_edge.log)"
    # Every listed case went through this eggrd, so a client that took one of them elsewhere
    # (another proxy variable, another eggrd) cannot pass.
    ok="$(count "$c-listed")" want="$(expect "$p" "$c" 7)"
    if [ "$ok" -ge "$want" ]; then pass "$c ($a): $ok listed requests passed on by $svc_edge (at least $want)"
    else fail "$c ($a): $ok listed requests passed on by $svc_edge (at least $want wanted)"; fi
  done
  # A client's own background traffic (Chromium asks Google's hosts at start) is refused too, as
  # it should be; named here, not failed.
  awk '$1 == "other" { print $2 ": also refused, " $4 ": " $3 }' <<< "$counts" | sort | uniq \
    | while read -r line; do note "$line"; done
  check "refusals from an address of no client" 0 "$(count unknown-refused)"
  check "listed.example refused by the list, on any port" 0 "$(count listed-refused)"

  if [ "$p" = chained ]; then
    step "Squid's access log"
    # A line per request when it ends: give the last tunnel a moment to close. Squid's native
    # format: $3 the client (eggrd), $4 the result code and status, $6 the method, $7 the URL.
    sleep 1
    compose exec -T squid cat /var/log/squid/access.log > "$LOGS/squid-access.log" 2>&1 || true
    # The clients' lines: those after the readiness probe's.
    squid_log="$(tail -n +$(($(skipped squid) + 1)) "$LOGS/squid-access.log")"
    printf '%s\n' "$squid_log" | awk 'NF >= 7 { print "    " $4, $6, $7 }' | sort | uniq -c | sed 's/^/  /'
    # edge-chained is on no network with the origins, so each listed request it passed on (each
    # client's, above) went through Squid: Squid must have carried as many, or more.
    carried="$(awk 'NF >= 7 && $4 ~ /^TCP_(TUNNEL|MISS)\/200$/' <<< "$squid_log" | wc -l | tr -d ' ')"
    passed_on="$(count listed-ok)"
    if [ "$passed_on" -gt 0 ] && [ "$carried" -ge "$passed_on" ]; then
      pass "Squid carried every listed request edge-chained passed on ($carried lines with 200, for $passed_on)"
    else
      fail "Squid logged $carried lines with 200 for the $passed_on listed requests edge-chained passed on (in $LOGS/squid-access.log)"
    fi
    check "Squid's lines naming a destination but listed.example" "" \
      "$(awk 'NF >= 7 && $7 !~ /^(http:\/\/)?listed\.example(:[0-9]+)?(\/|$)/' <<< "$squid_log")"
    check "Squid's lines from an address but edge-chained's (10.233.32.4)" "" \
      "$(awk 'NF >= 7 && $3 != "10.233.32.4"' <<< "$squid_log")"
    # Every request Squid carried, carried: a tunnel or a forwarded GET, each 200; the one refusal
    # is the CONNECT to port 80 below.
    check "Squid's lines but TCP_TUNNEL/200, TCP_MISS/200 and the refused CONNECT listed.example:80" "" \
      "$(awk 'NF >= 7 && $4 !~ /^TCP_(TUNNEL|MISS)\/200$/ \
        && !($4 ~ /DENIED\/403$/ && $6 == "CONNECT" && $7 == "listed.example:80")' <<< "$squid_log")"
    # As many of Squid's refusals as the clients that ran have parent-refused cases (EXPECT).
    want_denied=0
    for c in $ran; do want_denied=$((want_denied + $(expect chained "$c" 6))); done
    if [ "$want_denied" -gt 0 ]; then
      denied="$(awk 'NF >= 7 && $4 ~ /DENIED\/403$/ && $6 == "CONNECT" && $7 == "listed.example:80"' <<< "$squid_log" | wc -l | tr -d ' ')"
      if [ "$denied" -ge "$want_denied" ]; then pass "Squid refused CONNECT listed.example:80 ($denied), which eggrd answered as parent-refused"
      else fail "Squid refused CONNECT listed.example:80 $denied times (at least $want_denied wanted)"; fi
    fi
  fi
done
if [ "$IPV6" != 1 ]; then
  note "the IPv6 pass was not run (IPV6=1 runs it: compose.ipv6.yaml)"
fi

step "the matrix"
printf '%-9s %-56s %-6s %8s  %s\n' CLIENT CASE RESULT SECONDS "WHAT THE CLIENT SAID"
while IFS='|' read -r _ client case verdict secs how rc detail; do
  [ -n "$client" ] || continue
  [ "$how" = own ] && secs="${secs}*"
  printf '%-9s %-56s %-6s %8s  %s\n' "$client" "$case" "$verdict" "$secs" "$detail"
  [ "$verdict" = PASS ] || _FAILS=$((_FAILS + 1))
done <<< "$RESULTS"
printf '(* timed by the program itself, without its runtime start-up; refusals must be under %ss unless the case says otherwise)\n' "${REFUSE_LIMIT:-5}"
for p in $PASSES; do
  for c in $CLIENTS; do
    [ -n "$(expect "$p" "$c" 3)" ] || continue
    # A case's name starts "<pass>: " in every pass but edge (clients/lib.sh).
    awk -F'|' -v c="$c" -v p="$p" '$1 == "RESULT" && $2 == c \
      && (p == "edge" ? $3 !~ /^(auth|chained|v6): / : index($3, p ": ") == 1) { f = 1 }
      END { exit !f }' <<< "$RESULTS" || fail "$c gave no results in pass $p"
  done
done

summary

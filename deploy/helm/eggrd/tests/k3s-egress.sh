#!/usr/bin/env bash
# The chart's egress mode through a rolling restart, on k3s in docker (EGRESS-MODE.md §4.4, I4):
# two replicas behind the <fullname>-egress Service, an in-cluster origin serving a large file, and
# a client pod that downloads it through the egress Service with CONNECT (curl --proxytunnel, the
# origin's http:// inside the tunnel), slowed with --limit-rate. While the download runs,
# `kubectl rollout restart` replaces both replicas. The download must finish intact (the size and
# the sha256 the origin computed), the pod that carried it must have been terminating while it
# ran, and new connections made once the old pods have left the Service's endpoints must all land
# on the new pods.
#
# NOT run in CI (CI compute is kept down): run it locally.
#
#   deploy/helm/eggrd/tests/k3s-egress.sh --image eggrd:dev
#   KEEP=1 …            leave the cluster running
#   FORCE=1 …           remove a container already named $K3S_NAME (eggrd-k3s-egress) first, such
#                       as a cluster an earlier run kept; without it the script refuses to start
#   SIZE_MB=48 RATE=1M  the download: 48 MiB at 1 MiB/s, about 48 s (the defaults)
#   K3S_DOCKER_ARGS="…" extra `docker run` arguments for the k3s container (word-split)
#
# --image is an eggrd image whose entrypoint is the edgeguard binary, run as a non-root user (the
# release image, or distroless/cc with a glibc build copied to /usr/local/bin/edgeguard). It is
# side-loaded into the node; nothing is pulled for it.
#
# Needs bash, docker (privileged containers) and helm 3; kubectl is the node's own (docker exec),
# and so is `date` where a time is parsed (the k3s image's GNU date), so the host's date need only
# print `+%s`: Linux, macOS or busybox. Run from anywhere. Uses 127.0.0.1:${K3S_API_PORT:-16447}. Logs under target/k3s-egress/.
#
# On a Windows host with podman (no docker), the way it was run for I4: a rootful docker:dind
# container (dindr), the crate copied into it with LF endings, `apk add bash helm`, the image
# loaded with `podman save IMG | podman -c podman-machine-default-root exec -i dindr docker load`,
# and the script run inside dindr from a file (not piped to `sh -s`).
set -euo pipefail

NAME=k3s-egress.sh
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART="$(cd "$HERE/.." && pwd)"
CRATE="$(cd "$CHART/../../.." && pwd)"
IMAGE=""
KEEP=${KEEP:-0}
FORCE=${FORCE:-0}
SIZE_MB=${SIZE_MB:-48}
RATE=${RATE:-1M}
K3S_IMAGE=${K3S_IMAGE:-rancher/k3s:v1.31.14-k3s1}
BUSYBOX_IMAGE=docker.io/library/busybox:1.37
CURL_IMAGE=docker.io/curlimages/curl:8.11.1
N=${K3S_NAME:-eggrd-k3s-egress}
API_PORT=${K3S_API_PORT:-16447}
NS=egress-test
REL=eggrd
PROXY="http://$REL-egress.$NS.svc.cluster.local:3128"
ORIGIN_HOST="origin.$NS.svc.cluster.local"
ORIGIN="http://$ORIGIN_HOST:8080"
PROBES=8
DRAIN_DELAY=10
# The image under test goes into the node under a tag of this run's own, so that a run beside it
# cannot retag it between the `docker tag` and the import.
TAG="k3s-egress-$$-$RANDOM"
CID=""
TAGGED=""

while [ $# -gt 0 ]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    -h|--help) sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"; exit 0 ;;
    *) echo "$NAME: unknown option $1 (--help)" >&2; exit 2 ;;
  esac
done
[ -n "$IMAGE" ] || { echo "$NAME: --image is required" >&2; exit 2; }

LOGS="$CRATE/target/k3s-egress"
rm -rf "$LOGS"
mkdir -p "$LOGS"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/eggrd-k3s-egress.XXXXXX")"
KUBECONFIG_FILE="$WORK/kubeconfig"
T0=$(date +%s)

log() { echo "[$NAME +$(( $(date +%s) - T0 ))s] $*" >&2; }
ok() { echo "[$NAME +$(( $(date +%s) - T0 ))s] ok: $*" >&2; }
fail() { echo "[$NAME +$(( $(date +%s) - T0 ))s] FAIL: $*" >&2; exit 1; }
# wait_for <what> <seconds> <command...>
wait_for() {
  local what=$1 limit=$2 i
  shift 2
  for i in $(seq 1 "$limit"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "timed out after ${limit}s waiting for $what"
}
k() { docker exec -i "$N" kubectl -n "$NS" "$@"; }
h() { helm --kubeconfig "$KUBECONFIG_FILE" "$@"; }
pods() { k get pods -l app.kubernetes.io/name=eggrd -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'; }
# The egress records in a log: one access-log line per request, a tunnel's when it closes.
egress_records() { grep '"route":"egress"' "$1" | grep -F "$ORIGIN_HOST" || true; }

diagnose() {
  echo "--- $NAME diagnostics" >&2
  k get pods -o wide >&2 || true
  k get endpointslices -o wide >&2 || true
  k get events --sort-by=.lastTimestamp >&2 || true
  for p in $(pods 2>/dev/null); do k logs "$p" --tail=50 >&2 || true; done
  echo "---" >&2
}
cleanup() {
  local rc=$?
  [ "$rc" -ne 0 ] && diagnose
  # watch_old stops at its next pass once the stop file is there, so no `docker exec` of its own
  # is left behind (killing the subshell would orphan the one in flight); then the log followers.
  if [ -n "${WATCH_PID:-}" ]; then
    touch "$WORK/stop"
    wait "$WATCH_PID" 2>/dev/null || true
  fi
  for pid in $(jobs -p); do kill "$pid" 2>/dev/null || true; done
  # The host's tag only: the node keeps its import.
  if [ -n "$TAGGED" ]; then docker rmi "eggrd:$TAG" >/dev/null 2>&1 || true; fi
  if [ "$KEEP" = 1 ] && [ -n "$CID" ]; then
    log "KEEP=1: cluster $N ($CID) left running; KUBECONFIG=$KUBECONFIG_FILE; work dir $WORK; FORCE=1 on the next run removes it"
  else
    # Only the container this run created, by its ID: never one of the same name it found.
    if [ -n "$CID" ]; then docker rm -f -v "$CID" >/dev/null || rc=1; fi
    rm -rf "$WORK"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ── 0. the cluster ──────────────────────────────────────────────────────────────────────────────
# A container of the name already there may be a cluster an earlier run kept (KEEP=1), or another
# run's: it is removed only when asked.
if docker container inspect "$N" >/dev/null 2>&1; then
  [ "$FORCE" = 1 ] || fail "a container named $N already exists (a cluster kept with KEEP=1, or another run's): remove it with \`docker rm -f -v $N\`, run with FORCE=1 to have it removed, or set K3S_NAME (and K3S_API_PORT) for a cluster of this run's own"
  log "FORCE=1: removing the existing container $N"
  docker rm -f -v "$N" >/dev/null
fi
log "starting $K3S_IMAGE"
eviction='--kubelet-arg=eviction-hard=memory.available<50Mi,nodefs.available<1%,imagefs.available<1%'
# shellcheck disable=SC2086 # K3S_DOCKER_ARGS is a word list on purpose
CID=$(docker run -d --name "$N" --hostname "$N" --privileged --tmpfs /run --tmpfs /var/run \
  -p "127.0.0.1:$API_PORT:6443" ${K3S_DOCKER_ARGS:-} \
  "$K3S_IMAGE" server --disable=traefik --disable=metrics-server "$eviction")
[ -n "$CID" ] || fail "docker run printed no container ID"
nodes_ready() { [ "$(docker exec "$N" kubectl get nodes --no-headers 2>/dev/null | grep -c ' Ready ')" -eq 1 ]; }
wait_for "the node to be Ready" 180 nodes_ready
# Where the kernel refuses a negative oom_score_adj even to root, no pod sandbox starts;
# containerd's restrict_oom_score_adj keeps each at or above its own (as k3s-source.sh does).
if ! docker exec "$N" sh -c 'echo -998 > /proc/self/oom_score_adj' 2>/dev/null; then
  log "this kernel refuses a negative oom_score_adj: restricting containerd's"
  docker exec "$N" sh -c 'cd /var/lib/rancher/k3s/agent/etc/containerd &&
    sed -e "/DO NOT EDIT/d" \
        -e "s/^\[plugins.'"'"'io.containerd.cri.v1.runtime'"'"'\]$/&\n  restrict_oom_score_adj = true/" \
        config.toml > config-v3.toml.tmpl'
  docker restart "$N" >/dev/null
  sleep 5
  wait_for "the node to be Ready again" 180 nodes_ready
fi
docker exec "$N" cat /etc/rancher/k3s/k3s.yaml | sed "s#https://127.0.0.1:6443#https://127.0.0.1:$API_PORT#" > "$KUBECONFIG_FILE"
chmod 600 "$KUBECONFIG_FILE"
for image in "$BUSYBOX_IMAGE" "$CURL_IMAGE"; do
  docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null
done
# Whatever the image under test is called, it goes in as eggrd:$TAG (containerd's
# docker.io/library/eggrd:$TAG); cleanup removes the host's tag.
docker tag "$IMAGE" "eggrd:$TAG"
TAGGED=1
for image in "eggrd:$TAG" "$BUSYBOX_IMAGE" "$CURL_IMAGE"; do
  docker save "$image" | docker exec -i "$N" ctr -n k8s.io images import - >/dev/null
done
docker exec "$N" kubectl create namespace "$NS" >/dev/null
wait_for "the default service account" 60 k get serviceaccount default
ok "k3s up ($(docker exec "$N" kubectl version -o json | grep -m1 gitVersion | tr -d ' ",')); images side-loaded"

# ── 1. the origin: a large file and its sha256 ─────────────────────────────────────────────────
k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: origin, labels: { app: origin } }
spec:
  containers:
    - name: httpd
      image: $BUSYBOX_IMAGE
      imagePullPolicy: Never
      command: ["sh", "-c", "mkdir -p /www && head -c \$(( $SIZE_MB * 1048576 )) /dev/urandom > /www/big && sha256sum /www/big | cut -d' ' -f1 > /www/big.sha256 && echo small > /www/small && exec httpd -f -p 8080 -h /www"]
      readinessProbe: { tcpSocket: { port: 8080 }, periodSeconds: 1 }
---
apiVersion: v1
kind: Service
metadata: { name: origin }
spec:
  selector: { app: origin }
  ports: [{ port: 8080, targetPort: 8080 }]
YAML
k wait --for=condition=Ready --timeout=120s pod/origin >/dev/null || fail "the origin did not become Ready"
WANT_SHA=$(k exec origin -- cat /www/big.sha256 | tr -d '\r\n')
WANT_SIZE=$(( SIZE_MB * 1048576 ))
ok "origin serves /big, $WANT_SIZE bytes, sha256 $WANT_SHA"

# ── 2. the chart, egress on ─────────────────────────────────────────────────────────────────────
# The origin is in-cluster: its name resolves to a Service address, private, so public_only would
# refuse it unless a cidr entry lists it (the Service CIDR, 10.43.0.0/16 on k3s). Sources: the pod
# CIDR. A 90 s drain_timeout, so the download (about SIZE_MB/RATE seconds) ends inside the drain.
cat > "$WORK/values.yaml" <<YAML
image: { repository: docker.io/library/eggrd, tag: $TAG, pullPolicy: Never }
upstream: $ORIGIN
tls: { mode: "off" }
replicaCount: 2
drain: { delaySeconds: $DRAIN_DELAY, timeoutSeconds: 90, marginSeconds: 10 }
resources: { requests: { cpu: 50m, memory: 32Mi }, limits: { cpu: "1", memory: 256Mi } }
egress:
  enabled: true
  sources: ["10.42.0.0/16"]
  allow:
    - { host: "$ORIGIN_HOST", ports: [8080] }
    - { cidr: "10.43.0.0/16", ports: [8080] }
YAML
h install "$REL" "$CHART" -n "$NS" -f "$WORK/values.yaml" > "$LOGS/helm-install.log"
k rollout status deploy/$REL --timeout=180s >/dev/null || fail "the chart did not roll out"
GRACE=$(k get deploy $REL -o jsonpath='{.spec.template.spec.terminationGracePeriodSeconds}')
PRESTOP=$(k get deploy $REL -o jsonpath='{.spec.template.spec.containers[0].lifecycle.preStop.sleep.seconds}')
[ "$GRACE" = $(( PRESTOP + DRAIN_DELAY + 90 + 2 + 10 + 5 + 10 )) ] || fail "terminationGracePeriodSeconds $GRACE is not preStop $PRESTOP + $DRAIN_DELAY + 90 + 2 + 10 + 5 + 10"
k get configmap $REL -o jsonpath='{.data.edgeguard\.toml}' > "$LOGS/edgeguard.toml"
OLD_PODS=$(pods | sort)
[ "$(echo "$OLD_PODS" | wc -l)" -eq 2 ] || fail "expected two eggrd pods, got: $OLD_PODS"
ok "installed: two replicas ($(echo $OLD_PODS)), preStop sleep ${PRESTOP}s, terminationGracePeriodSeconds $GRACE"

# A probe through the egress Service before anything else: CONNECT, then the origin's /small.
probe() {
  k run "probe-$1" --restart=Never --image="$CURL_IMAGE" --image-pull-policy=Never --command -- \
    curl -sS --max-time 20 -x "$PROXY" --proxytunnel -o /dev/null -w '%{http_code}' "$ORIGIN/small" >/dev/null
  k wait --for=jsonpath='{.status.phase}'=Succeeded --timeout=60s "pod/probe-$1" >/dev/null \
    || { k logs "probe-$1" >&2 || true; fail "probe $1 through the egress Service did not succeed"; }
  [ "$(k logs "probe-$1")" = 200 ] || fail "probe $1 answered $(k logs "probe-$1"), not 200"
}
probe warmup
ok "a CONNECT through $PROXY reaches the origin"

# Every old pod's log, followed until its container exits: the record of a tunnel is written when it
# closes, after the pod has started to terminate.
for p in $OLD_PODS; do
  docker exec "$N" kubectl -n "$NS" logs -f "$p" > "$LOGS/old-$p.log" 2>&1 &
done

# ── 3. the download, then the rolling restart ──────────────────────────────────────────────────
k run client --restart=Never --image="$CURL_IMAGE" --image-pull-policy=Never --command -- sh -c \
  "curl -sS -x '$PROXY' --proxytunnel --limit-rate '$RATE' -o /tmp/big -w 'size=%{size_download} status=%{http_code} time=%{time_total}\n' '$ORIGIN/big' && echo sha256=\$(sha256sum /tmp/big | cut -d' ' -f1)" >/dev/null
k wait --for=condition=Ready --timeout=60s pod/client >/dev/null || fail "the client pod did not start"
sleep 3
START=$(date +%s)
k rollout restart deploy/$REL >/dev/null
log "download running; rollout restart at +$(( START - T0 ))s"

# Beside everything else, every second: each old pod's deletionTimestamp and
# deletionGracePeriodSeconds (set by the API server when the roll deletes it: the time the kubelet
# may kill it, and how long before that the deletion was asked for), and when the pod is gone.
watch_old() {
  local p out
  while [ ! -e "$WORK/stop" ]; do
    for p in $OLD_PODS; do
      [ -e "$WORK/gone-$p" ] && continue
      if out=$(docker exec "$N" kubectl -n "$NS" get pod "$p" --request-timeout=5s -o jsonpath='{.metadata.deletionTimestamp}{" "}{.metadata.deletionGracePeriodSeconds}' 2>&1); then
        out=${out% }
        [ -n "$out" ] && [ ! -e "$WORK/del-$p" ] && echo "$out" > "$WORK/del-$p"
      elif echo "$out" | grep -q NotFound; then
        date +%s > "$WORK/gone-$p"
      fi
    done
    sleep 1
  done
}
watch_old &
WATCH_PID=$!
# An RFC 3339 UTC time in whole seconds, parsed by the node's GNU date: `date -d` is not POSIX,
# and macOS's date has no -d.
epoch() { docker exec "$N" date -u -d "$(echo "$1" | sed 's/T/ /; s/\.[0-9]*//; s/Z$//')" +%s; }
# When pod $1's deletion was asked for: its deletionTimestamp less its grace period.
deleted_at() { local ts grace; read -r ts grace < "$WORK/del-$1"; echo $(( $(epoch "$ts") - grace )); }

# Until the client is done.
ROLLED=""
PROBED=""
while :; do
  phase=$(k get pod client -o jsonpath='{.status.phase}')
  now=$(date +%s)
  if [ -z "$ROLLED" ] && k rollout status deploy/$REL --timeout=1s >/dev/null 2>&1; then
    ROLLED=$now
    log "rollout complete at +$(( now - START ))s after the restart"
  fi
  # New connections, once both old pods have left the egress Service's ready endpoints (and 2 s
  # for kube-proxy): while the download still runs on an old pod, if it does.
  if [ -n "$ROLLED" ] && [ -z "$PROBED" ]; then
    READY_IPS=$(k get endpointslices -l kubernetes.io/service-name=$REL-egress \
      -o jsonpath='{range .items[*].endpoints[?(@.conditions.ready==true)]}{.addresses[0]}{"\n"}{end}' | sort | tr '\n' ' ')
    OLD_IPS_READY=0
    for p in $OLD_PODS; do
      ip=$(k get pod "$p" -o jsonpath='{.status.podIP}' 2>/dev/null || true)
      [ -n "$ip" ] && echo " $READY_IPS" | grep -q " $ip " && OLD_IPS_READY=1
    done
    if [ "$OLD_IPS_READY" = 0 ] && [ -n "$READY_IPS" ]; then
      sleep 2
      PROBE_AT=$(date +%s)
      still=$(k get pod client -o jsonpath='{.status.phase}')
      log "old pods out of the egress endpoints (ready: $READY_IPS); $PROBES new connections at +$(( PROBE_AT - START ))s, the download $([ "$still" = Running ] && echo still running || echo already done)"
      for i in $(seq 1 $PROBES); do probe "$i"; done
      PROBED=$(date +%s)
      PROBED_WHILE=$still
    fi
  fi
  case "$phase" in Succeeded|Failed) break ;; esac
  [ $(( now - START )) -lt 600 ] || fail "the download has not ended after 600s"
  sleep 1
done
END=$(date +%s)
k logs client > "$LOGS/client.log" 2>&1 || true
[ "$phase" = Succeeded ] || fail "the client ended $phase: $(cat "$LOGS/client.log")"
log "client: $(tr '\n' ' ' < "$LOGS/client.log")"
GOT_SIZE=$(sed -n 's/.*size=\([0-9]*\).*/\1/p' "$LOGS/client.log")
GOT_SHA=$(sed -n 's/^sha256=//p' "$LOGS/client.log")
[ "$GOT_SIZE" = "$WANT_SIZE" ] || fail "the download got $GOT_SIZE bytes, not $WANT_SIZE"
[ "$GOT_SHA" = "$WANT_SHA" ] || fail "the download's sha256 is $GOT_SHA, not the origin's $WANT_SHA"
ok "the download finished intact across the restart: $GOT_SIZE bytes, sha256 $GOT_SHA, $(( END - START ))s after the restart"
[ -n "$PROBED" ] || fail "the old pods never left the egress Service's ready endpoints while the download ran"

# ── 4. which pod carried what ──────────────────────────────────────────────────────────────────
k rollout status deploy/$REL --timeout=180s >/dev/null || fail "the rollout did not complete"
for p in $OLD_PODS; do
  wait_for "$p to be gone" 200 test -e "$WORK/gone-$p"
  [ -e "$WORK/del-$p" ] || fail "$p was never seen terminating"
done
sleep 1
NEW_PODS=$(pods | sort)
for p in $NEW_PODS; do
  echo "$OLD_PODS" | grep -qx "$p" && fail "$p is both an old and a new pod"
  k logs "$p" > "$LOGS/new-$p.log" 2>&1 || true
done
CARRIER=""
for p in $OLD_PODS; do
  n=$(egress_records "$LOGS/old-$p.log" | wc -l)
  most=$(egress_records "$LOGS/old-$p.log" | sed -n 's/.*"bytes_out":\([0-9]*\).*/\1/p' | sort -n | tail -1)
  if [ -n "$most" ] && [ "$most" -ge "$WANT_SIZE" ]; then CARRIER=$p; CARRIER_BYTES=$most; fi
  log "old pod $p: deleted at +$(( $(deleted_at "$p") - START ))s (deletionTimestamp and grace: $(cat "$WORK/del-$p")), gone at +$(( $(cat "$WORK/gone-$p") - START ))s after the restart; $n egress record(s)"
done
NEW_COUNT=0
for p in $NEW_PODS; do
  n=$(egress_records "$LOGS/new-$p.log" | wc -l)
  NEW_COUNT=$(( NEW_COUNT + n ))
  log "new pod $p: $n egress record(s)"
done
if [ -z "$CARRIER" ]; then
  for p in $OLD_PODS; do egress_records "$LOGS/old-$p.log" >&2; done
  fail "no old pod's log has the download's record (bytes_out $WANT_SIZE or more)"
fi
egress_records "$LOGS/old-$CARRIER.log" | grep -m1 "\"bytes_out\":$CARRIER_BYTES[,}]" | tee "$LOGS/download-record.json" >&2
grep -q '"egress_end":"shutdown"' "$LOGS/download-record.json" && fail "the download's tunnel was cut at shutdown"
# The record is written when the tunnel closes: its time is the download's end on that pod.
DELETED=$(deleted_at "$CARRIER")
CLOSED=$(epoch "$(sed -n 's/^{"timestamp":"\([^"]*\)".*/\1/p' "$LOGS/download-record.json")")
grep -E 'shutdown signal|draining|drain' "$LOGS/old-$CARRIER.log" | sed -n 's/^{"timestamp":"\([^"]*\)".*"message":"\([^"]*\)".*/  \1  \2/p' >&2 || true
# The deletion only asks: the kubelet runs the preStop and sends SIGTERM once it sees it. The pod's
# own log says when the signal came (main.rs, "shutdown signal received; draining"); drain_delay
# after it, the listener stopped accepting and the drain began. The tunnel must close after that,
# so it was carried through the drain rather than finished before it (whole seconds, both rounded
# down, so the test is strict).
SIGNAL_TS=$(grep -m1 -F '"shutdown signal received' "$LOGS/old-$CARRIER.log" | sed -n 's/^{"timestamp":"\([^"]*\)".*/\1/p' || true)
[ -n "$SIGNAL_TS" ] || fail "$CARRIER, which carried the download, never logged its shutdown signal (\"shutdown signal received\")"
SIGNALLED=$(epoch "$SIGNAL_TS")
[ "$(( SIGNALLED + DRAIN_DELAY ))" -lt "$CLOSED" ] \
  || fail "$CARRIER, which carried the download, was signalled at +$(( SIGNALLED - START ))s: its drain_delay (${DRAIN_DELAY}s) had not passed when the tunnel closed at +$(( CLOSED - START ))s, so the download ended before the drain (a shorter download than the roll needs; raise SIZE_MB)"
ok "$CARRIER carried the download: deleted at +$(( DELETED - START ))s, signalled at +$(( SIGNALLED - START ))s, draining from +$(( SIGNALLED + DRAIN_DELAY - START ))s, the tunnel closed at +$(( CLOSED - START ))s ($(sed -n 's/.*"egress_end":"\([^"]*\)".*/\1/p' "$LOGS/download-record.json"), $(( CLOSED - SIGNALLED - DRAIN_DELAY ))s into the drain), the pod gone at +$(( $(cat "$WORK/gone-$CARRIER") - START ))s"
# The old pods carried the download (above) and none of the probes made after they left the
# endpoints: no record of theirs started at or after PROBE_AT (its start is the record's time, when
# the tunnel closed, less its duration_ms; a second early for the rounding of both). Whatever else
# they carried before (the warm-up) is not counted. The new pods served every one of the probes.
LATE=0
for p in $OLD_PODS; do
  while IFS= read -r line; do
    ts=$(printf '%s\n' "$line" | sed -n 's/^{"timestamp":"\([^"]*\)".*/\1/p')
    ms=$(printf '%s\n' "$line" | sed -n 's/.*"duration_ms":\([0-9]*\).*/\1/p')
    [ -n "$ts" ] || fail "an egress record in $p's log has no timestamp: $line"
    started=$(( $(epoch "$ts") - ${ms:-0} / 1000 ))
    if [ "$started" -ge $(( PROBE_AT - 1 )) ]; then
      LATE=$(( LATE + 1 ))
      printf '%s\n' "$line" >&2
    fi
  done < <(egress_records "$LOGS/old-$p.log")
done
[ "$LATE" -eq 0 ] || fail "the old pods carried $LATE connection(s) made after they left the egress endpoints (+$(( PROBE_AT - START ))s)"
[ "$NEW_COUNT" -eq "$PROBES" ] || fail "the new pods wrote $NEW_COUNT egress records, not the $PROBES probes"
ok "the $PROBES connections made after the old pods left the endpoints (+$(( PROBE_AT - START ))s, the download $PROBED_WHILE) all landed on the new pods ($(echo $NEW_PODS))"
ok "egress through a rolling restart: the tunnel in flight finished intact, new tunnels went to the new pods"

# shellcheck shell=sh
# Sourced by each client's script, in its container (busybox or coreutils sh; no bash needed).
#
#   attempt <case> ok         <pattern> command...   the command succeeds and its output matches
#   attempt <case> refused    <pattern> command...   the command fails, its output matches (the
#                                                    proxy's refusal, as the client words it), and
#                                                    it took under REFUSE_LIMIT seconds (default 5)
#   attempt <case> refused<N> <pattern> command...   the same, under N seconds
#
# The command may be a shell function. One line per case for matrix.sh:
#   RESULT|client|case|PASS or FAIL|seconds|timing|rc=N|detail
# The time is the command's (`wall`), read from /proc/uptime, so a container's start is not in
# it. A program that prints `ELAPSED <seconds>` reports its own time instead (`own`), without its
# runtime's start-up (the JVM, a browser launch).
#
# matrix.sh runs each client once per pass (PASS), each through its own eggrd (PROXY):
#   edge     (the default) http://edge:3128, every case
#   auth     http://edge-auth:3128, `auth = "basic"` (I3); CREDS is the user:password it takes
#   chained  http://edge-chained:3128, with Squid as its parent (I4)
#   v6       eggrd at its IPv6 address (compose.ipv6.yaml), curl only
# A case's name says its pass when it is not edge. A client whose proxy comes from HTTPS_PROXY or
# http_proxy (compose.yaml sets them to edge) gets this pass's PROXY there.
CLIENT="${CLIENT:?set CLIENT}"
PASS="${PASS:-edge}"
PROXY="${PROXY:-http://edge:3128}"
[ -z "${HTTPS_PROXY:-}" ] || export HTTPS_PROXY="$PROXY"
[ -z "${http_proxy:-}" ] || export http_proxy="$PROXY"
# PROXY with user:password in it, as a workload writes credentials into its proxy URL.
creds_in() { echo "http://$1@${PROXY#http://}"; }
LIMIT="${REFUSE_LIMIT:-5}"
# Nothing waits longer than this, refused or not: a hang is a FAIL with its output, never a
# matrix that does not finish.
CAP="${ATTEMPT_CAP:-60}"

now() { cut -d' ' -f1 /proc/uptime; }

# The pids of the processes under $1, from /proc's parent links. A process the client ran with
# a process group or session of its own is still found; one already re-parented away is not.
descendants() {
  _root="$1"
  for _s in /proc/[0-9]*/stat; do
    read -r _l < "$_s" 2>/dev/null || continue
    _p="${_s#/proc/}"
    _l="${_l##*) }" # past the command name, which may hold spaces or parentheses
    set -- $_l      # state, then the parent's pid
    echo "${_p%/stat} $2"
  done | awk -v root="$_root" '
    { parent[$1] = $2 }
    END {
      want[root] = 1
      do {
        grew = 0
        for (p in parent) if (!(p in want) && (parent[p] in want)) { want[p] = 1; grew = 1 }
      } while (grew)
      for (p in want) if (p != root) print p
    }'
}

# Kills $1 and everything under it: all stopped first, so none forks or is re-parented while
# the rest are found, then killed. A subshell has no process group to kill: without a terminal,
# `set -m` is refused, and the command may be a shell function, which `timeout` cannot run.
kill_tree() {
  _pids="$1"
  for _ in 1 2 3; do
    _pids="$1 $(descendants "$1")"
    kill -STOP $_pids 2>/dev/null
  done
  kill -KILL $_pids 2>/dev/null
}

_n=0
attempt() {
  _case="$1" _want="$2" _pat="$3"
  shift 3
  [ "$PASS" = edge ] || _case="$PASS: $_case"
  _limit="$LIMIT"
  case "$_want" in
    refused?*) _limit="${_want#refused}" _want=refused ;;
  esac
  # A file per attempt: nothing an earlier attempt left behind can write into this one's output.
  _n=$((_n + 1))
  _file="/tmp/attempt.$_n.out"
  _t0="$(now)"
  ("$@") > "$_file" 2>&1 &
  _pid=$!
  (sleep "$CAP" && kill_tree "$_pid" && echo "(killed after ${CAP}s)" >> "$_file") &
  _dog=$!
  wait "$_pid"
  _rc=$?
  _t1="$(now)"
  kill_tree "$_dog"
  wait "$_dog" 2>/dev/null
  _out="$(cat "$_file")"
  _secs="$(awk -v a="$_t0" -v b="$_t1" 'BEGIN { printf "%.2f", b - a }')"
  _own="$(printf '%s\n' "$_out" | sed -n 's/^ELAPSED \([0-9.]*\)$/\1/p' | tail -1)"
  _how=wall
  if [ -n "$_own" ]; then
    _secs="$_own"
    _how=own
  fi
  _verdict=FAIL
  _matches=0
  printf '%s\n' "$_out" | grep -qiE -- "$_pat" && _matches=1
  if [ "$_want" = ok ]; then
    [ "$_rc" -eq 0 ] && [ "$_matches" = 1 ] && _verdict=PASS
  elif [ "$_rc" -ne 0 ] && [ "$_matches" = 1 ] \
    && awk -v s="$_secs" -v l="$_limit" 'BEGIN { exit !(s < l) }'; then
    _verdict=PASS
  fi
  _detail="$(printf '%s\n' "$_out" | grep -iE -- "$_pat" | head -1)"
  [ -n "$_detail" ] || _detail="$(printf '%s\n' "$_out" | grep -v '^ELAPSED ' | tail -1)"
  _detail="$(printf '%s' "$_detail" | tr -d '\r|' | sed 's/^ *//' | cut -c1-110)"
  [ "$_want" = refused ] && _detail="under ${_limit}s: $_detail"
  echo "RESULT|$CLIENT|$_case|$_verdict|$_secs|$_how|rc=$_rc|$_detail"
  if [ "$_verdict" != PASS ]; then
    echo "--- $CLIENT $_case: expected $_want matching /$_pat/; its output:"
    printf '%s\n' "$_out" | tail -25 | sed 's/^/    /'
  fi
}

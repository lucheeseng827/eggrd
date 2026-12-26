#!/bin/sh
# Rewrite the trusted_forwarders block of an eggrd config from Cloudflare's published ranges.
#
#   ./update-ranges.sh [--check] [config]      (default config: edgeguard.toml beside this script)
#
# Rewrites only the lines between "# BEGIN cloudflare-ranges" and "# END cloudflare-ranges", in
# place and atomically, and prints the diff. eggrd hot-reloads trusted_forwarders. With --check it
# writes nothing and exits 1 when the file is out of date, for a scheduled job to notice.
#
# A fetch that is not a list of CIDRs (an error page, a captive portal, an empty answer) is refused
# and leaves the file alone: a bad fetch must never become the list of who may write
# X-Forwarded-For. CF_IPS_V4_URL / CF_IPS_V6_URL override the sources (file:// for tests).
set -eu

check=0
if [ "${1:-}" = "--check" ]; then
  check=1
  shift
fi
conf=${1:-$(dirname "$0")/edgeguard.toml}
v4_url=${CF_IPS_V4_URL:-https://www.cloudflare.com/ips-v4}
v6_url=${CF_IPS_V6_URL:-https://www.cloudflare.com/ips-v6}

die() { echo "update-ranges: $*" >&2; exit 2; }

[ -f "$conf" ] || die "$conf: no such file"
# Exactly one BEGIN, then exactly one END after it: anything else would drop lines or write the
# key twice.
markers=$(grep -n -E '^# (BEGIN|END) cloudflare-ranges' "$conf" | sed -E 's/^([0-9]+):# (BEGIN|END).*/\2/' | tr '\n' ' ')
[ "$markers" = "BEGIN END " ] ||
  die "$conf: needs one '# BEGIN cloudflare-ranges' line followed by one '# END cloudflare-ranges' line (found: ${markers:-none}); file left unchanged"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() {
  case "$1" in
    file://*) cp "${1#file://}" "$2" ;;
    *) curl -fsS --max-time 20 "$1" -o "$2" ;;
  esac || die "could not fetch $1"
  # One CIDR per line; blank lines and CR line endings tolerated.
  tr -d '\r' < "$2" | awk 'NF' > "$2.clean"
}

fetch "$v4_url" "$tmp/v4"
fetch "$v6_url" "$tmp/v6"

# Every line a whole, valid CIDR of the right family: octets 0-255 and a prefix up to 32 for IPv4;
# one to eight groups of one to four hex digits, at most one "::" and a prefix up to 128 for IPv6.
# The first bad line names itself and nothing is written.
bad=$(awk -F/ '
  NF != 2 || $2 !~ /^[0-9]+$/ || $2 + 0 > 32 || $2 + 0 == 0 { print; exit }
  { n = split($1, o, ".")
    if (n != 4) { print; exit }
    # 0-255 with no leading zero: eggrd parses these with Rust, which refuses "01" or "0001".
    for (i = 1; i <= 4; i++) if (o[i] !~ /^(0|[1-9][0-9]*)$/ || o[i] + 0 > 255) { print; exit } }
' "$tmp/v4.clean")
[ -z "$bad" ] || die "$v4_url: \"$bad\" is not an IPv4 CIDR (or is a /0); file left unchanged"
bad=$(awk -F/ '
  NF != 2 || $2 !~ /^[0-9]+$/ || $2 + 0 > 128 || $2 + 0 == 0 { print; exit }
  { a = tolower($1); dbl = gsub(/::/, "::", a)
    if (dbl > 1 || a ~ /:::/) { print; exit }
    if (a ~ /^:[^:]/ || a ~ /[^:]:$/) { print; exit }
    n = split(a, g, ":"); groups = 0
    for (i = 1; i <= n; i++) {
      if (g[i] == "") continue
      if (g[i] !~ /^[0-9a-f]+$/ || length(g[i]) > 4) { print; exit }
      groups++
    }
    if (groups == 0 || groups > 8 || (dbl == 0 && groups != 8) || (dbl == 1 && groups > 7)) { print; exit } }
' "$tmp/v6.clean")
[ -z "$bad" ] || die "$v6_url: \"$bad\" is not an IPv6 CIDR (or is a /0); file left unchanged"
n4=$(wc -l < "$tmp/v4.clean")
n6=$(wc -l < "$tmp/v6.clean")
[ "$n4" -ge 5 ] || die "$v4_url: only $n4 IPv4 ranges; expected more, file left unchanged"
[ "$n6" -ge 3 ] || die "$v6_url: only $n6 IPv6 ranges; expected more, file left unchanged"

today=$(date -u +%Y-%m-%d)
{
  echo "# BEGIN cloudflare-ranges: written by update-ranges.sh from https://www.cloudflare.com/ips-v4 and ips-v6 on $today"
  echo "trusted_forwarders = ["
  cat "$tmp/v4.clean" "$tmp/v6.clean" | sed 's/.*/  "&",/'
  echo "]"
  echo "# END cloudflare-ranges"
} > "$tmp/block"

# Everything outside the markers is kept byte for byte.
awk -v block="$tmp/block" '
  /^# BEGIN cloudflare-ranges/ { while ((getline line < block) > 0) print line; skip = 1; next }
  /^# END cloudflare-ranges/   { skip = 0; next }
  !skip { print }
' "$conf" > "$tmp/new"

# The date line alone is not a change. Compared with it removed, not by reading diff's output:
# BusyBox diff (Alpine) prints unified diffs by default, so a `^[<>]` filter saw no change at all.
grep -v '^# BEGIN cloudflare-ranges' "$conf" > "$tmp/old.cmp" || true
grep -v '^# BEGIN cloudflare-ranges' "$tmp/new" > "$tmp/new.cmp" || true
if cmp -s "$tmp/old.cmp" "$tmp/new.cmp"; then
  echo "update-ranges: $conf is current ($n4 IPv4, $n6 IPv6 ranges)"
  exit 0
fi

diff -u "$conf" "$tmp/new" || true
if [ "$check" = 1 ]; then
  echo "update-ranges: $conf is out of date" >&2
  exit 1
fi
# Same directory, then rename: a reader (or eggrd's watcher) never sees half a file. The new file
# takes the old one's owner, group and mode first (`cp -p`, then the contents written into it):
# a root job rewriting a root:eggrd 0640 config must not leave eggrd unable to read it. If they
# could not be kept, the original stays.
meta() { ls -ln "$1" | awk '{ print substr($1, 1, 10), $3, $4 }'; }
out=$(mktemp "$(dirname "$conf")/.edgeguard.toml.XXXXXX")
if ! cp -p "$conf" "$out" 2>/dev/null || ! cat "$tmp/new" > "$out"; then
  rm -f "$out"
  die "could not prepare the new file beside $conf; file left unchanged"
fi
if [ "$(meta "$out")" != "$(meta "$conf")" ]; then
  rm -f "$out"
  die "could not keep $conf's owner, group and mode ($(meta "$conf")); file left unchanged"
fi
mv "$out" "$conf"
echo "update-ranges: wrote $conf ($n4 IPv4, $n6 IPv6 ranges)"

#!/bin/sh
# Tests for update-ranges.sh, against local files: no network.
#
#   sh deploy/reference/cloudflare/update-ranges.test.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
script="$here/update-ranges.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pass=0

ok() { pass=$((pass + 1)); echo "ok - $1"; }
fail() { echo "FAIL - $1" >&2; exit 1; }

# The lists as the committed config has them.
sed -n '/^# BEGIN cloudflare-ranges/,/^# END cloudflare-ranges/p' "$here/edgeguard.toml" |
  sed -n 's/^  "\([^"]*\)",$/\1/p' > "$work/all"
grep -v ':' "$work/all" > "$work/v4"
grep ':' "$work/all" > "$work/v6"
[ -s "$work/v4" ] && [ -s "$work/v6" ] || fail "could not read the committed ranges"

run() { # run <v4 file> <v6 file> [--check]; prints the exit code
  set +e
  CF_IPS_V4_URL="file://$1" CF_IPS_V6_URL="file://$2" sh "$script" ${3:-} "$work/conf.toml" \
    > "$work/out" 2>&1
  echo $?
  set -e
}
fresh() { cp "$here/edgeguard.toml" "$work/conf.toml"; }
unchanged() { cmp -s "$here/edgeguard.toml" "$work/conf.toml"; }
parses() { python3 -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' "$1"; }

# 1. The published lists match the file: nothing is written, not even the date.
fresh
[ "$(run "$work/v4" "$work/v6")" = 0 ] || fail "current lists: $(cat "$work/out")"
unchanged || fail "current lists rewrote the file"
grep -q "is current" "$work/out" || fail "current lists: no 'is current'"
ok "a current file is left byte for byte"

# 2. A new range is written in, and nothing outside the markers moves.
fresh
{ cat "$work/v4"; echo "198.51.100.0/24"; } > "$work/v4-new"
[ "$(run "$work/v4-new" "$work/v6")" = 0 ] || fail "new range: $(cat "$work/out")"
grep -q '"198.51.100.0/24",' "$work/conf.toml" || fail "new range not written"
sed '/^# BEGIN cloudflare-ranges/,/^# END cloudflare-ranges/d' "$here/edgeguard.toml" > "$work/a"
sed '/^# BEGIN cloudflare-ranges/,/^# END cloudflare-ranges/d' "$work/conf.toml" > "$work/b"
cmp -s "$work/a" "$work/b" || fail "lines outside the markers changed"
parses "$work/conf.toml" || fail "the rewritten file is not TOML"
ok "a new range is written, the rest of the file is untouched, and it still parses"

# 3. --check reports drift with exit 1 and writes nothing.
fresh
[ "$(run "$work/v4-new" "$work/v6" --check)" = 1 ] || fail "--check on drift: $(cat "$work/out")"
unchanged || fail "--check wrote the file"
ok "--check exits 1 on drift and writes nothing"

# 4. Anything that is not a CIDR list is refused, and the file is left alone.
printf '<!doctype html><title>Sign in to the Wi-Fi</title>\n' > "$work/html"
: > "$work/empty"
printf '0.0.0.0/0\n1.1.1.0/24\n1.0.0.0/24\n8.8.8.0/24\n9.9.9.0/24\n' > "$work/slash0"
head -2 "$work/v4" > "$work/short"
for bad in html empty slash0 short; do
  fresh
  code=$(run "$work/$bad" "$work/v6")
  [ "$code" = 2 ] || fail "$bad as the IPv4 list: exit $code, $(cat "$work/out")"
  unchanged || fail "$bad as the IPv4 list changed the file"
done
fresh
code=$(run "$work/v4" "$work/html")
[ "$code" = 2 ] && unchanged || fail "an HTML IPv6 list was accepted"
ok "an error page, an empty answer, a /0 or a short list is refused and changes nothing"

# 5. Entries that look like CIDRs but are not.
for entry in "999.999.999.999/24" "10.0.0/24" "1.2.3.4/33" "0001.2.3.4/24" "01.2.3.4/24" "1.2.3.04/24"; do
  fresh
  { cat "$work/v4"; echo "$entry"; } > "$work/v4-bad"
  code=$(run "$work/v4-bad" "$work/v6")
  [ "$code" = 2 ] && unchanged || fail "IPv4 entry $entry was accepted (exit $code)"
done
for entry in ":/32" "2400:cb00:/32" "2400::cb00::/32" "2400:cb00g::/32" "1:2:3:4:5:6:7/64" "2606:4700::/129"; do
  fresh
  { cat "$work/v6"; echo "$entry"; } > "$work/v6-bad"
  code=$(run "$work/v4" "$work/v6-bad")
  [ "$code" = 2 ] && unchanged || fail "IPv6 entry $entry was accepted (exit $code)"
done
ok "out-of-range octets, short addresses, bad groups and prefixes are refused"

# 6. The markers: missing, out of order, or twice, the file is left alone.
grep -v 'cloudflare-ranges' "$here/edgeguard.toml" > "$work/conf.toml"
code=$(run "$work/v4-new" "$work/v6")
[ "$code" = 2 ] || fail "no markers: exit $code"
awk '/^# BEGIN cloudflare-ranges/ { b = $0; next } /^# END cloudflare-ranges/ { print; print b; next } { print }' \
  "$here/edgeguard.toml" > "$work/conf.toml"
cp "$work/conf.toml" "$work/swapped"
code=$(run "$work/v4-new" "$work/v6")
[ "$code" = 2 ] && cmp -s "$work/swapped" "$work/conf.toml" || fail "END before BEGIN: exit $code"
{ cat "$here/edgeguard.toml"; sed -n '/^# BEGIN cloudflare-ranges/,/^# END cloudflare-ranges/p' "$here/edgeguard.toml"; } \
  > "$work/conf.toml"
cp "$work/conf.toml" "$work/twice"
code=$(run "$work/v4-new" "$work/v6")
[ "$code" = 2 ] && cmp -s "$work/twice" "$work/conf.toml" || fail "two marker pairs: exit $code"
ok "missing, swapped or repeated markers are refused and change nothing"

# 7. The rewritten file keeps the original's mode, and its owner and group when run as root.
fresh
chmod 0640 "$work/conf.toml"
if [ "$(id -u)" = 0 ]; then
  chown nobody "$work/conf.toml"
  chgrp "$(id -gn nobody 2>/dev/null || echo nogroup)" "$work/conf.toml" 2>/dev/null || true
fi
before=$(ls -ln "$work/conf.toml" | awk '{ print substr($1, 1, 10), $3, $4 }')
[ "$(run "$work/v4-new" "$work/v6")" = 0 ] || fail "metadata case: $(cat "$work/out")"
after=$(ls -ln "$work/conf.toml" | awk '{ print substr($1, 1, 10), $3, $4 }')
[ "$before" = "$after" ] || fail "owner, group or mode changed: $before -> $after"
grep -q '"198.51.100.0/24",' "$work/conf.toml" || fail "metadata case: not rewritten"
if [ "$(id -u)" = 0 ]; then
  ok "mode, owner and group are kept ($after)"
else
  ok "mode is kept ($after; owner and group checked only when run as root)"
fi

echo "update-ranges.test.sh: $pass passed"

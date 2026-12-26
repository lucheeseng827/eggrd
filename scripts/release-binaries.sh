#!/usr/bin/env bash
# The prebuilt release binaries: package each one, and check a release's set before it is
# published. Run by .github/workflows/release.yml on the mirror; runnable by hand.
#
#   scripts/release-binaries.sh package <binary> <version> <triple> <outdir>
#       Refuse a binary that is not statically linked or, where it can run here, does not report
#       `edgeguard <version>`. Then write <outdir>/eggrd-<version>-<triple>.tar.gz, holding
#       eggrd-<version>-<triple>/{edgeguard,LICENSE,edgeguard.toml}, and its .sha256.
#
#   scripts/release-binaries.sh verify <dir> <version> [--signed]
#       <dir> holds exactly the release's binaries: a tarball and a matching .sha256 for every
#       target, and with --signed a .sigstore.json bundle beside each (six files). The bundles
#       themselves are checked by `cosign verify-blob`, which needs the signer's identity.
#
# Run from the crate root (LICENSE and edgeguard.toml are read from there).
set -euo pipefail

TARGETS=(x86_64-unknown-linux-musl aarch64-unknown-linux-musl)

die() { echo "release-binaries: $*" >&2; exit 1; }

name_for() { echo "eggrd-$1-$2"; }

package() {
  [ $# -eq 4 ] || die "usage: package <binary> <version> <triple> <outdir>"
  local bin=$1 version=$2 triple=$3 out=$4
  [ -f "$bin" ] || die "no binary at $bin"
  case " ${TARGETS[*]} " in *" $triple "*) ;; *) die "$triple is not a release target (${TARGETS[*]})" ;; esac

  # The point of these binaries is that they run on any Linux: one that links a libc would not.
  local kind
  kind=$(file -b "$bin")
  case "$kind" in
    *"statically linked"* | *"static-pie linked"*) ;;
    *) die "$bin is not statically linked: $kind" ;;
  esac

  # Built on a native runner, so it runs here: the version it reports must be this release's.
  if [ "${triple%%-*}" = "$(uname -m)" ]; then
    local reported
    reported=$("$bin" --version)
    [ "$reported" = "edgeguard $version" ] || die "$bin reports \"$reported\", not \"edgeguard $version\""
  else
    echo "release-binaries: $triple does not run on $(uname -m); not checking its version" >&2
  fi

  local name stage
  name=$(name_for "$version" "$triple")
  stage=$(mktemp -d)
  mkdir -p "$stage/$name" "$out"
  install -m 0755 "$bin" "$stage/$name/edgeguard"
  install -m 0644 LICENSE edgeguard.toml "$stage/$name/"
  # The same bytes for the same inputs: fixed owner, order and times, and no gzip timestamp.
  local epoch=${SOURCE_DATE_EPOCH:-0}
  tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -cf - "$name" \
    | gzip -n -9 > "$out/$name.tar.gz"
  rm -rf "$stage"
  (cd "$out" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
  echo "$out/$name.tar.gz"
}

verify() {
  [ $# -ge 2 ] && [ $# -le 3 ] || die "usage: verify <dir> <version> [--signed]"
  local dir=$1 version=$2 signed=false
  [ "${3:-}" = "--signed" ] && signed=true
  [ $# -lt 3 ] || [ "$3" = "--signed" ] || die "unknown option $3"
  [ -d "$dir" ] || die "no directory $dir"

  local want=() triple name
  for triple in "${TARGETS[@]}"; do
    name=$(name_for "$version" "$triple")
    want+=("$name.tar.gz" "$name.tar.gz.sha256")
    $signed && want+=("$name.tar.gz.sigstore.json")
  done
  local have
  # Portable (no GNU `find -printf`), so the check runs by hand on macOS too.
  have=$(cd "$dir" && for f in * .[!.]*; do if [ -f "$f" ]; then echo "$f"; fi; done | sort)
  local expected
  expected=$(printf '%s\n' "${want[@]}" | sort)
  [ "$have" = "$expected" ] || die "$dir holds
$have
but a release of $version holds
$expected"

  for triple in "${TARGETS[@]}"; do
    name=$(name_for "$version" "$triple")
    (cd "$dir" && sha256sum --quiet -c "$name.tar.gz.sha256") || die "$name.tar.gz does not match its .sha256"
    # Listed first, not piped into `grep -q`: grep stops at the match and tar's SIGPIPE would fail
    # the pipeline under pipefail.
    local listing
    listing=$(tar -tzf "$dir/$name.tar.gz") || die "$name.tar.gz is not a gzip tarball"
    grep -qx "$name/edgeguard" <<<"$listing" || die "$name.tar.gz has no $name/edgeguard"
  done
  echo "release-binaries: ${#want[@]} files for $version check out"
}

cmd=${1:-}
shift || true
case "$cmd" in
  package) package "$@" ;;
  verify) verify "$@" ;;
  *) die "usage: $0 package|verify ..." ;;
esac

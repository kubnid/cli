#!/bin/sh
# Install kubnid: the latest release of github.com/kubnid/cli for this machine, checked against the release's
# checksums.txt before anything is installed (spec kubnid-access, ACC-073).
#
#   curl -fsSL https://cli.kubnid.com/install.sh | sh
#
# KUBNID_INSTALL_DIR  where to put the binary (default: ~/.local/bin, or /usr/local/bin when run as root)
# KUBNID_VERSION      a version such as 1.2.0 (default: the latest)
set -eu

repo=kubnid/cli
die() { echo "kubnid install: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is needed"; }
need curl
need tar
need uname

case "$(uname -s)" in
  Darwin) os=darwin ;;
  Linux) os=linux ;;
  *) die "unsupported system $(uname -s): download a release from https://github.com/$repo/releases" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) die "unsupported processor $(uname -m)" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else die "sha256sum or shasum is needed to check the download"; fi

version="${KUBNID_VERSION:-}"
if [ -z "$version" ]; then
  # The redirect of /releases/latest names the tag; unlike the API, it has no rate limit for anonymous callers.
  version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest" | sed -n 's#.*/tag/v\{0,1\}##p')
  [ -n "$version" ] || die "cannot find the latest release"
fi
version="${version#v}"

archive="kubnid_${version}_${os}_${arch}.tar.gz"
base="https://github.com/$repo/releases/download/v$version"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/$archive" "$base/$archive" || die "cannot download $archive"
curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt" || die "cannot download checksums.txt"
want=$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/checksums.txt")
[ -n "$want" ] || die "checksums.txt does not list $archive"
[ "$(sha "$tmp/$archive")" = "$want" ] || die "the checksum of $archive does not match: nothing installed"
tar -xzf "$tmp/$archive" -C "$tmp" kubnid

if [ -n "${KUBNID_INSTALL_DIR:-}" ]; then dir=$KUBNID_INSTALL_DIR
elif [ "$(id -u)" = 0 ]; then dir=/usr/local/bin
else dir="$HOME/.local/bin"; fi
mkdir -p "$dir"
cp "$tmp/kubnid" "$dir/kubnid.new" && chmod 0755 "$dir/kubnid.new" && mv -f "$dir/kubnid.new" "$dir/kubnid"

echo "kubnid $version installed in $dir (checksum verified)."
case ":$PATH:" in *":$dir:"*) ;; *) echo "Add $dir to your PATH, for instance: export PATH=\"$dir:\$PATH\"" ;; esac
echo "Next: kubnid login"

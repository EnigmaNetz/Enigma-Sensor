#!/usr/bin/env bash
# Stages the Zeek runtime the Linux sensor runs from the vendored zeek-lts-core package.
#
# Usage: stage-bundle.sh <deb-dir> <dest>
#   <deb-dir>  directory holding zeek-lts-core_<version>_amd64.deb and its SHA256SUMS
#   <dest>     directory to create, for example
#              <package root>/usr/local/lib/enigma-sensor/zeek
#
# <dest> gets bin/zeek, share/zeek/** and empty lib/zeek/plugins and lib/zeek/spicy. The
# sensor points ZEEKPATH, ZEEK_PLUGIN_PATH and ZEEK_SPICY_MODULE_PATH at these, so the
# package's built-in /opt/zeek prefix is never used. Nothing is installed: the package is
# only unpacked (dpkg-deb -x), so its maintainer scripts never run.
#
# The bundle is built in a temporary directory and moved to <dest> only once every check has
# passed, so a failure (the package does not match SHA256SUMS, or the staged zeek does not
# report the expected version) neither creates nor changes <dest>. The version check runs the binary, so the
# host needs Zeek's shared libraries (libmaxminddb0, libzmq5, libkrb5-3, libssl3, libpcap).
set -euo pipefail

ZEEK_VERSION=8.0.10
PACKAGE=zeek-lts-core

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <deb-dir> <dest>" >&2
  exit 2
fi
deb_dir=$1
dest=$2

for tool in dpkg-deb sha256sum; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: $tool is required to stage the Zeek bundle." >&2
    exit 1
  fi
done

if [ ! -f "$deb_dir/SHA256SUMS" ]; then
  echo "ERROR: $deb_dir/SHA256SUMS does not exist." >&2
  exit 1
fi
if [ -e "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then
  echo "ERROR: $dest already exists and is not empty." >&2
  exit 1
fi

# Every file the manifest lists must match, and the manifest must name exactly one
# zeek-lts-core package of the expected version.
if ! (cd "$deb_dir" && sha256sum -c --strict SHA256SUMS); then
  echo "ERROR: the vendored Zeek package in $deb_dir fails checksum verification." >&2
  exit 1
fi
deb_names=$(awk -v p="^${PACKAGE}_${ZEEK_VERSION//./\\.}-[0-9]+_amd64\\.deb\$" '$2 ~ p { print $2 }' "$deb_dir/SHA256SUMS")
if [ "$(printf '%s\n' "$deb_names" | grep -c .)" != "1" ]; then
  echo "ERROR: $deb_dir/SHA256SUMS must list exactly one ${PACKAGE}_${ZEEK_VERSION}-*_amd64.deb." >&2
  exit 1
fi
deb="$deb_dir/$deb_names"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

dpkg-deb -x "$deb" "$work/root"
src="$work/root/opt/zeek"
if [ ! -f "$src/bin/zeek" ] || [ ! -d "$src/share/zeek" ]; then
  echo "ERROR: $deb has no opt/zeek/bin/zeek or opt/zeek/share/zeek." >&2
  exit 1
fi

stage="$work/zeek"
mkdir -p "$stage/bin" "$stage/share" "$stage/lib/zeek/plugins" "$stage/lib/zeek/spicy"
cp "$src/bin/zeek" "$stage/bin/zeek"
cp -R "$src/share/zeek" "$stage/share/zeek"

# Fixed modes so the result does not depend on the caller's umask.
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$stage/bin/zeek"

# --version reads no scripts or plugins, so it needs no ZEEKPATH; env -i proves the staged
# binary runs on its own.
if ! version_out=$(env -i PATH=/usr/bin:/bin "$stage/bin/zeek" --version 2>&1); then
  echo "ERROR: the staged zeek does not run: $version_out" >&2
  if command -v ldd >/dev/null 2>&1; then
    ldd "$stage/bin/zeek" 2>&1 | grep 'not found' >&2 || true
  fi
  exit 1
fi
case "$version_out" in
  *" version $ZEEK_VERSION") ;;
  *)
    echo "ERROR: the staged zeek reports '$version_out', expected version $ZEEK_VERSION." >&2
    exit 1
    ;;
esac

if [ -d "$dest" ]; then
  rmdir "$dest"
fi
mkdir -p "$(dirname -- "$dest")"
mv "$stage" "$dest"
echo "Staged Zeek $ZEEK_VERSION from $(basename -- "$deb") at $dest"

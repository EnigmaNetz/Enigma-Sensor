#!/usr/bin/env bash
# Container-based install test for the Linux release layout.
#
# Proves the release installs a sensor package that carries its own Zeek 8.0.10 at
# /usr/local/lib/enigma-sensor/zeek, that the sensor processes a capture with that Zeek,
# and that the installer never installs, removes or changes a system Zeek: /opt/zeek, Zeek
# packages, apt holds and apt sources are byte-identical before and after, on a clean host,
# on a host with a newer held Zeek and poisoned Zeek search paths, and on hosts an earlier
# release installed. The OpenSUSE Build Service is blackholed for every run.
#
# Usage: bash scripts/test-linux-install.sh   (no arguments, any cwd)
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
ZEEK_DEB_DIR="$REPO_ROOT/installer/linux/zeek/ubuntu-22.04"
SYNTHETIC_PCAP="$REPO_ROOT/internal/records/testdata/synthetic.pcap"
BUNDLE_PREFIX=./usr/local/lib/enigma-sensor/zeek

TEST_API_KEY="citest"
TEST_NETWORK_ID="ci-test-network"

FAILURES=0

pass() {
  echo "PASS: $1"
}

fail() {
  echo "FAIL: $1"
  if [ "$#" -gt 1 ]; then
    echo "      $2"
  fi
  FAILURES=$((FAILURES + 1))
}

# Reads the last "MARK <name>=<value>" line out of captured container output.
mark_value() {
  printf '%s\n' "$1" | sed -n "s/^MARK $2=//p" | tail -n 1
}

# expect_mark <output> <mark> <expected value> <check label>
expect_mark() {
  local got
  got=$(mark_value "$1" "$2")
  if [ "$got" = "$3" ]; then
    pass "$4"
  else
    fail "$4" "$2: got '${got:-<no marker>}', expected '$3'"
  fi
}

# expect_same <output> <mark> <check label>: <mark>_before and <mark>_after match and are set.
expect_same() {
  local before after
  before=$(mark_value "$1" "${2}_before")
  after=$(mark_value "$1" "${2}_after")
  if [ -n "$before" ] && [ "$before" = "$after" ]; then
    pass "$3"
  else
    fail "$3" "${2}: before '${before:-<no marker>}', after '${after:-<no marker>}'"
  fi
}

WORK_DIR=""
cleanup() {
  if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

# --- Prerequisites -----------------------------------------------------------
# A missing prerequisite is a hard error, never a silently skipped phase.
missing=""
for tool in go docker dos2unix fakeroot dpkg-deb sha256sum git python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    missing="$missing $tool"
  fi
done
if [ -n "$missing" ]; then
  echo "ERROR: missing required tools:$missing"
  echo "       Install them and re-run, for example:"
  echo "       sudo apt-get update && sudo apt-get install -y dos2unix fakeroot"
  echo "       Go 1.27+ and Docker must also be on PATH. Building the package runs the"
  echo "       bundled zeek, which needs libmaxminddb0, libzmq5 and libkrb5-3."
  exit 1
fi

WORK_DIR=$(mktemp -d)

# --- Phase 1: build and check the release layout ------------------------------
echo "=== Phase 1: build and check the release layout ==="

cd "$REPO_ROOT"
(cd "$REPO_ROOT/installer/debian" && bash build-deb.sh)

# Pick the deb just built by its version: bin/ is a scratch directory, and an
# older build left there would otherwise sort first.
SENSOR_VERSION=$(awk '/^Version: /{print $2}' "$REPO_ROOT/installer/debian/DEBIAN/control")
SENSOR_DEB="$REPO_ROOT/bin/enigma-sensor_${SENSOR_VERSION}_amd64.deb"
if [ ! -e "$SENSOR_DEB" ]; then
  echo "ERROR: no sensor deb produced at $SENSOR_DEB"
  exit 1
fi

# Mirrors "Prepare release zip" in build-artifacts-reusable.yml: the installer and the
# sensor package, and no Zeek packages.
RELEASE_DIR="$WORK_DIR/release"
mkdir -p "$RELEASE_DIR"
cp "$REPO_ROOT/installer/install-enigma-sensor.sh" "$SENSOR_DEB" "$RELEASE_DIR/"

deb_listing=$(dpkg-deb -c "$SENSOR_DEB")
# Prints the mode column of the entry at path $1 in the listing.
deb_mode() {
  printf '%s\n' "$deb_listing" | awk -v p="$1" '$6 == p { print $1 }'
}

if [ "$(deb_mode "$BUNDLE_PREFIX/bin/zeek")" = "-rwxr-xr-x" ]; then
  pass "package ships the bundled zeek executable (0755)"
else
  fail "package ships the bundled zeek executable (0755)" \
    "mode of $BUNDLE_PREFIX/bin/zeek is '$(deb_mode "$BUNDLE_PREFIX/bin/zeek")'"
fi
if [ "$(deb_mode "$BUNDLE_PREFIX/share/zeek/base/init-bare.zeek")" = "-rw-r--r--" ]; then
  pass "package ships the bundled Zeek scripts"
else
  fail "package ships the bundled Zeek scripts" "no $BUNDLE_PREFIX/share/zeek/base/init-bare.zeek"
fi
for dir in lib/zeek/plugins lib/zeek/spicy share/zeek/base; do
  if [ "$(deb_mode "$BUNDLE_PREFIX/$dir/")" = "drwxr-xr-x" ]; then
    pass "package has a traversable $dir/ in the bundle"
  else
    fail "package has a traversable $dir/ in the bundle" "mode '$(deb_mode "$BUNDLE_PREFIX/$dir/")'"
  fi
done
if awk '$6 ~ /^\.\/opt\// { found = 1 } END { exit !found }' <<<"$deb_listing"; then
  fail "package installs nothing under /opt" "the listing has ./opt/ entries"
else
  pass "package installs nothing under /opt"
fi

relations=$(dpkg-deb -f "$SENSOR_DEB" Depends Pre-Depends Recommends Conflicts Breaks Replaces Provides)
if grep -qi zeek <<<"$relations"; then
  fail "package declares no relation to a Zeek package" "$relations"
else
  pass "package declares no relation to a Zeek package"
fi

# Tamper protection moved from install time to build time: stage-bundle.sh must refuse a
# vendored package with one flipped byte and leave nothing behind.
cp -r "$ZEEK_DEB_DIR" "$WORK_DIR/tampered"
tampered_deb=$(ls "$WORK_DIR"/tampered/zeek-lts-core_*.deb)
orig_byte=$(od -An -tx1 -j 4096 -N 1 "$tampered_deb" | tr -d ' ')
if [ "$orig_byte" = "00" ]; then flip='\001'; else flip='\000'; fi
# shellcheck disable=SC2059 # flip is a printf escape on purpose
printf "$flip" | dd of="$tampered_deb" bs=1 seek=4096 count=1 conv=notrunc 2>/dev/null
if bash "$REPO_ROOT/installer/linux/zeek/stage-bundle.sh" "$WORK_DIR/tampered" "$WORK_DIR/tampered-out" >/dev/null 2>&1; then
  fail "stage-bundle.sh refuses a tampered Zeek package" "it exited 0"
elif [ -e "$WORK_DIR/tampered-out" ]; then
  fail "stage-bundle.sh refuses a tampered Zeek package" "it left $WORK_DIR/tampered-out behind"
else
  pass "stage-bundle.sh refuses a tampered Zeek package"
fi

# --- Shared container pieces ---------------------------------------------------
# Runs first in every container. security.ubuntu.com is a set of servers that can
# be out of step: apt can read an index on one that lists a package a stale one
# then 404s, which failed installs at random. archive.ubuntu.com carries the same
# -security pocket, so list it as a second source; apt tries it when a download
# from the first fails. No-op on Debian images.
APT_MIRROR_PRELUDE=$(cat <<'CONTAINER'
if [ -f /etc/apt/sources.list ]; then
  fallback=$(sed -n 's#^deb http://security.ubuntu.com/ubuntu#deb http://archive.ubuntu.com/ubuntu#p' /etc/apt/sources.list)
  if [ -n "$fallback" ]; then
    printf '%s\n' "$fallback" > /etc/apt/sources.list.d/ci-security-fallback.list
  fi
fi
for f in /etc/apt/sources.list.d/*.sources; do
  [ -e "$f" ] && sed -i 's#^URIs: http://security.ubuntu.com/ubuntu/$#& http://archive.ubuntu.com/ubuntu/#' "$f"
done
true
CONTAINER
)

# The --add-host blackhole means any attempt to reach the OpenSUSE repository
# fails outright. The container stays on the default network so apt can still
# resolve the shared libraries from the distribution's own repositories.
run_install_container() {
  local image="$1"
  shift
  { printf '%s\n' "$APT_MIRROR_PRELUDE"; cat; } | docker run --rm -i \
    --add-host download.opensuse.org:127.0.0.1 \
    -e "ENIGMA_API_KEY=$TEST_API_KEY" \
    -e "ENIGMA_NETWORK_ID=$TEST_NETWORK_ID" \
    -e DEBIAN_FRONTEND=noninteractive \
    -v "$RELEASE_DIR:/release:ro" \
    -v "$SYNTHETIC_PCAP:/testdata/synthetic.pcap:ro" \
    "$@" \
    "$image" bash -s
}

# Snapshots of everything the installer must leave alone. Each prints one line:
#   MARK <name>_<when>=<value>
SNAPSHOT_FUNCS=$(cat <<'CONTAINER'
# Hash of a tree's names, types, modes, owners, sizes, mtimes, link targets and contents.
tree_sum() {
  if [ ! -e "$1" ]; then echo absent; return; fi
  (cd "$1" && {
    find . -printf '%y %m %U %G %s %T@ %p -> %l\n' | LC_ALL=C sort
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
  } | sha256sum | cut -d' ' -f1)
}
snapshot() {
  echo "MARK opt_zeek_$1=$(tree_sum /opt/zeek)"
  echo "MARK apt_sources_$1=$({ tree_sum /etc/apt/sources.list.d; tree_sum /etc/apt/trusted.gpg.d; sha256sum /etc/apt/sources.list /usr/share/keyrings/security_zeek.gpg 2>&1; } | sha256sum | cut -d' ' -f1)"
  holds=$(apt-mark showhold | LC_ALL=C sort | tr '\n' ' ')
  echo "MARK holds_$1=${holds:-none}"
  pkgs=$(dpkg-query -W -f='${Package}=${Version}=${db:Status-Abbrev};' 'zeek*' 2>/dev/null | tr -d ' ')
  echo "MARK zeek_pkgs_$1=${pkgs:-none}"
  manual=$(apt-mark showmanual | { grep '^zeek' || true; } | LC_ALL=C sort | tr '\n' ' ')
  echo "MARK zeek_manual_$1=${manual:-none}"
}
CONTAINER
)

# Points the installed sensor at an ingest directory holding the synthetic capture, runs it
# until the capture is processed, and reports which Zeek ran and what it wrote. Upload is
# off. Whatever ZEEK* variables the calling script exported are inherited by the sensor.
CAPTURE_CHECK=$(cat <<'CONTAINER'
mkdir -p /tmp/ingest/incoming
cp /testdata/synthetic.pcap /tmp/ingest/incoming/synthetic.pcap
cat > /etc/enigma-sensor/config.json <<'JSON'
{
  "network_id": "ci-test-network",
  "capture": { "enabled": false, "output_dir": "/tmp/ingest-out" },
  "enigma_api": { "upload": false },
  "pcap_ingest": {
    "enabled": true,
    "watch_dir": "/tmp/ingest",
    "poll_interval_seconds": 1,
    "file_stable_seconds": 1
  }
}
JSON
chmod 600 /etc/enigma-sensor/config.json
(cd / && exec /usr/local/bin/enigma-sensor) > /tmp/sensor.out 2>&1 &
sensor_pid=$!
ingest=timeout
for _ in $(seq 1 120); do
  if [ -e /tmp/ingest/processed/synthetic.pcap ]; then ingest=processed; break; fi
  if [ -e /tmp/ingest/failed/synthetic.pcap ]; then ingest=failed; break; fi
  if ! kill -0 "$sensor_pid" 2>/dev/null; then ingest=exited; break; fi
  sleep 1
done
kill "$sensor_pid" 2>/dev/null
wait "$sensor_pid" 2>/dev/null
sed 's/^/SENSOR /' /tmp/sensor.out
echo "MARK ingest=$ingest"
if grep -qF 'Running Zeek: /usr/local/lib/enigma-sensor/zeek/bin/zeek ' /tmp/sensor.out; then
  echo "MARK zeek_run=bundled"
else
  echo "MARK zeek_run=other"
fi
if [ -s /tmp/ingest/processing/ja3_ja4.xlsx ]; then
  echo "MARK ja3_ja4=nonempty"
else
  echo "MARK ja3_ja4=empty"
fi
CONTAINER
)

# Checks the marks CAPTURE_CHECK prints. $1 is the output, $2 the check label prefix.
check_capture() {
  expect_mark "$1" ingest processed "$2: the sensor processed the synthetic capture"
  expect_mark "$1" zeek_run bundled "$2: the sensor ran /usr/local/lib/enigma-sensor/zeek/bin/zeek"
  expect_mark "$1" ja3_ja4 nonempty "$2: the bundled Zeek wrote ja3_ja4 records"
}

# Checks the installer's result and the bundled Zeek it installed.
check_install() {
  expect_mark "$1" installer_exit 0 "$2: installer exit status is 0"
  expect_mark "$1" sensor_status "install ok installed" "$2: dpkg -s enigma-sensor is install ok installed"
  expect_mark "$1" sensor_version "$SENSOR_VERSION" "$2: enigma-sensor $SENSOR_VERSION is installed"
  expect_mark "$1" bundled_zeek "/usr/local/lib/enigma-sensor/zeek/bin/zeek version 8.0.10" \
    "$2: the bundled zeek reports 8.0.10"
  if grep -q '^Removing enigma-sensor' <<<"$1"; then
    fail "$2: apt never removed the sensor" "the installer output shows 'Removing enigma-sensor'"
  else
    pass "$2: apt never removed the sensor"
  fi
}

INSTALL_MARKS=$(cat <<'CONTAINER'
echo "MARK installer_exit=$installer_exit"
echo "MARK sensor_status=$(dpkg -s enigma-sensor 2>&1 | sed -n 's/^Status: //p')"
echo "MARK sensor_version=$(dpkg -s enigma-sensor 2>&1 | sed -n 's/^Version: //p')"
echo "MARK bundled_zeek=$(env -i /usr/local/lib/enigma-sensor/zeek/bin/zeek --version 2>&1 | head -n 1)"
CONTAINER
)

# --- Phase 2: clean hosts --------------------------------------------------------
CLEAN_SCRIPT="$SNAPSHOT_FUNCS"$(cat <<'CONTAINER'

apt-get update >/dev/null
snapshot before
cd /release
bash install-enigma-sensor.sh
installer_exit=$?
echo "MARK config_mode=$(stat -c %a /etc/enigma-sensor/config.json 2>&1)"
CONTAINER
)"
$INSTALL_MARKS
$CAPTURE_CHECK
snapshot after"

for image in ubuntu:22.04 ubuntu:24.04 debian:12 debian:13; do
  echo "=== Phase 2: clean install on $image ==="
  out=""
  status=0
  out=$(run_install_container "$image" <<<"$CLEAN_SCRIPT" 2>&1) || status=$?
  printf '%s\n' "$out"
  if [ "$status" -ne 0 ]; then
    fail "$image: container run completed" "docker run exited $status"
  fi
  check_install "$out" "$image"
  expect_mark "$out" config_mode 600 "$image: /etc/enigma-sensor/config.json is mode 600"
  expect_mark "$out" opt_zeek_after absent "$image: no /opt/zeek is created"
  expect_mark "$out" zeek_pkgs_after none "$image: no Zeek package is installed"
  expect_same "$out" apt_sources "$image: apt sources and keys are unchanged"
  expect_same "$out" zeek_manual "$image: which Zeek packages are marked manual is unchanged"
  if grep -q 'left in place, no longer used by the sensor' <<<"$out"; then
    fail "$image: no /opt/zeek note on a host without /opt/zeek" "the note was printed"
  else
    pass "$image: no /opt/zeek note on a host without /opt/zeek"
  fi
  check_capture "$out" "$image"
done

# --- Phase 3: newer held Zeek and poisoned search paths (22.04) ------------------
# The host has a zeek-core 9.0.2 stub, held, whose /opt/zeek holds a zeek that reports
# 9.0.2, a base/init-bare.zeek that does not parse, a plugin and a Spicy module that are
# not ELF files, the OpenSUSE apt source and keys an earlier installer configured, and
# ZEEK* variables in the environment pointing at all of it. Bundled Zeek built for
# /opt/zeek would load each of these by default; any one of them stops it.
echo "=== Phase 3: held zeek-core 9.0.2 and poisoned Zeek paths on ubuntu:22.04 ==="
POISON_SCRIPT="$SNAPSHOT_FUNCS"$(cat <<'CONTAINER'

set -e
apt-get update >/dev/null
p=/tmp/poison
mkdir -p $p/DEBIAN $p/opt/zeek/bin $p/opt/zeek/share/zeek/base \
  $p/opt/zeek/lib/zeek/plugins/Poison/lib $p/opt/zeek/lib/zeek/spicy
printf 'Package: zeek-core\nVersion: 9.0.2-0\nArchitecture: amd64\nMaintainer: test\nDescription: stub of a newer system Zeek\n' > $p/DEBIAN/control
printf '#!/bin/sh\necho "/opt/zeek/bin/zeek version 9.0.2"\n' > $p/opt/zeek/bin/zeek
chmod 755 $p/opt/zeek/bin/zeek
echo 'this is not a Zeek script {' > $p/opt/zeek/share/zeek/base/init-bare.zeek
echo 'Poison::Garbage' > $p/opt/zeek/lib/zeek/plugins/Poison/__zeek_plugin__
head -c 4096 /dev/urandom > $p/opt/zeek/lib/zeek/plugins/Poison/lib/Poison_Garbage.linux-x86_64.so
head -c 4096 /dev/urandom > $p/opt/zeek/lib/zeek/spicy/poison.hlto
dpkg-deb --build $p /tmp/zeek-core-poison.deb >/dev/null
dpkg -i /tmp/zeek-core-poison.deb >/dev/null
apt-mark hold zeek-core
# Commented out so apt never fetches it; the installer must still leave the file alone.
echo '# deb [signed-by=/usr/share/keyrings/security_zeek.gpg] https://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' \
  > /etc/apt/sources.list.d/security:zeek.list
cp /usr/share/keyrings/ubuntu-archive-keyring.gpg /usr/share/keyrings/security_zeek.gpg
cp /usr/share/keyrings/ubuntu-archive-keyring.gpg /etc/apt/trusted.gpg.d/security_zeek.gpg
export ZEEKPATH=/opt/zeek/share/zeek
export ZEEK_PLUGIN_PATH=/opt/zeek/lib/zeek/plugins
export ZEEK_SPICY_MODULE_PATH=/opt/zeek/lib/zeek/spicy
export ZEEK_PLUGIN_ACTIVATE=Poison::Garbage
set +e
snapshot before
echo "MARK system_zeek_before=$(/opt/zeek/bin/zeek --version 2>&1 | head -n 1)"
cd /release
bash install-enigma-sensor.sh </dev/null
installer_exit=$?
CONTAINER
)"
$INSTALL_MARKS
$CAPTURE_CHECK
snapshot after
echo \"MARK system_zeek_after=\$(/opt/zeek/bin/zeek --version 2>&1 | head -n 1)\""
out=""
status=0
out=$(run_install_container ubuntu:22.04 <<<"$POISON_SCRIPT" 2>&1) || status=$?
printf '%s\n' "$out"
if [ "$status" -ne 0 ]; then
  fail "poisoned host: container run completed" "docker run exited $status"
fi
expect_mark "$out" holds_before "zeek-core " "poisoned host: zeek-core 9.0.2 is installed and held before the install"
check_install "$out" "poisoned host"
expect_same "$out" opt_zeek "poisoned host: /opt/zeek is byte-identical"
expect_same "$out" holds "poisoned host: apt holds are unchanged"
expect_same "$out" apt_sources "poisoned host: the OpenSUSE apt source and keys are unchanged"
expect_same "$out" zeek_pkgs "poisoned host: installed Zeek packages are unchanged"
expect_same "$out" zeek_manual "poisoned host: which Zeek packages are marked manual is unchanged"
expect_mark "$out" system_zeek_after "/opt/zeek/bin/zeek version 9.0.2" "poisoned host: /opt/zeek/bin/zeek still reports 9.0.2"
if grep -q 'left in place, no longer used by the sensor' <<<"$out"; then
  pass "poisoned host: installer notes /opt/zeek was left in place"
else
  fail "poisoned host: installer notes /opt/zeek was left in place" "no note in the output"
fi
check_capture "$out" "poisoned host"

# --- Phases 4 and 5: hosts an earlier release installed ---------------------------
# Old Zeek packages come from git because OBS no longer serves them. A stub stands in for
# the old sensor package; only its dependency matters.
fetch_ref() {
  if ! git -C "$REPO_ROOT" cat-file -e "$1^{commit}" 2>/dev/null; then
    # CI checks out with depth 1.
    git -C "$REPO_ROOT" fetch -q --depth 1 origin "$1"
  fi
}

# Releases up to 1.9.3 installed Zeek 8.0.5 as zeek-core, zeekctl and zeek-client.
OLD_ZEEK_REF=87f2f3c4f7e2d015526456f20218f3e84a8189e3
OLD_ZEEK_DIR="$WORK_DIR/zeek-8.0.5"
mkdir -p "$OLD_ZEEK_DIR"
fetch_ref "$OLD_ZEEK_REF"
for f in SHA256SUMS zeek-core_8.0.5-0_amd64.deb zeekctl_8.0.5-0_amd64.deb zeek-client_8.0.5-0_all.deb; do
  git -C "$REPO_ROOT" show "$OLD_ZEEK_REF:installer/linux/zeek/$f" > "$OLD_ZEEK_DIR/$f"
done

# Release 1.9.5 installed Zeek 8.0.10 as zeek-lts-core, zeekctl-lts and zeek-lts-client,
# with a sensor package that depends on zeek-lts-core | zeek-core.
LTS_ZEEK_REF=a084ecb10bcd97c8fe87a4566c1fb65f6de2e5f5
LTS_ZEEK_DIR="$WORK_DIR/zeek-lts-8.0.10"
mkdir -p "$LTS_ZEEK_DIR"
fetch_ref "$LTS_ZEEK_REF"
for f in SHA256SUMS zeek-lts-core_8.0.10-0_amd64.deb zeekctl-lts_8.0.10-0_amd64.deb zeek-lts-client_8.0.10-0_all.deb; do
  git -C "$REPO_ROOT" show "$LTS_ZEEK_REF:installer/linux/zeek/ubuntu-24.04/$f" > "$LTS_ZEEK_DIR/$f"
done

for dir in "$OLD_ZEEK_DIR" "$LTS_ZEEK_DIR"; do
  if ! (cd "$dir" && sha256sum -c --quiet SHA256SUMS); then
    echo "ERROR: the old Zeek packages in $dir fail their SHA256SUMS"
    exit 1
  fi
done

# Builds the host an earlier release left, from the old Zeek packages in /old and a stub
# sensor package. $1 is the stub's version, $2 its Depends, and $3 the release shape:
#   lts     1.9.5: the zeek-lts packages, installed directly.
#   obs     1.9.3 (7514c7c): "apt install zeek=8.0.5-0" from the OpenSUSE repository, so a
#           manual zeek metapackage (a stub here, OBS no longer serves it) with zeek-core,
#           zeekctl and zeek-client as automatic dependencies, and that repository's source
#           line and trusted.gpg.d key left behind. OBS is blackholed for the run.
#   broken  as obs, plus a source with no Release file, so apt-get update exits nonzero.
# Two conffiles are then edited.
old_host_setup() {
  cat <<CONTAINER
set -e
apt-get update >/dev/null
mkdir -p /tmp/stub/DEBIAN
printf 'Package: enigma-sensor\nVersion: $1\nArchitecture: all\nMaintainer: test\nDepends: $2\nDescription: stub\n' > /tmp/stub/DEBIAN/control
dpkg-deb --build /tmp/stub /tmp/enigma-sensor-old.deb >/dev/null
old_debs="/old/*.deb"
if [ "$3" != lts ]; then
  mkdir -p /tmp/zeek-meta/DEBIAN
  printf 'Package: zeek\nVersion: 8.0.5-0\nArchitecture: all\nMaintainer: test\nDepends: zeek-core (= 8.0.5-0), zeekctl (= 8.0.5-0), zeek-client (= 8.0.5-0)\nDescription: stub of the OpenSUSE zeek metapackage\n' > /tmp/zeek-meta/DEBIAN/control
  dpkg-deb --build /tmp/zeek-meta /tmp/zeek-meta.deb >/dev/null
  old_debs="\$old_debs /tmp/zeek-meta.deb"
fi
# An Ubuntu publication reaches its archive servers at different times, so the lists can name
# a .deb the server answering the download does not have yet (404). Refetch and try again.
n=1
until apt-get install -y --no-install-recommends \$old_debs /tmp/enigma-sensor-old.deb >/dev/null; do
  [ \$n -lt 3 ] || exit 100
  n=\$((n + 1)); sleep 10; apt-get update >/dev/null
done
if [ "$3" != lts ]; then
  apt-mark auto zeek-core zeekctl zeek-client >/dev/null
  . /etc/os-release
  echo "deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_\${VERSION_ID}/ /" > /etc/apt/sources.list.d/security:zeek.list
  cp /usr/share/keyrings/ubuntu-archive-keyring.gpg /etc/apt/trusted.gpg.d/security_zeek.gpg
fi
if [ "$3" = broken ]; then
  mkdir -p /srv/broken-repo
  echo "deb file:/srv/broken-repo/ /" > /etc/apt/sources.list.d/broken.list
fi
echo "# enigma-upgrade-test" >> /opt/zeek/etc/node.cfg
echo "# enigma-upgrade-test" >> /opt/zeek/share/zeek/site/local.zeek
set +e
CONTAINER
}

UPGRADE_BODY="$SNAPSHOT_FUNCS"$(cat <<'CONTAINER'

echo "MARK before_sensor=$(dpkg -s enigma-sensor | sed -n 's/^Version: //p')"
echo "MARK system_zeek_before=$(/opt/zeek/bin/zeek --version 2>&1 | head -n 1)"
snapshot before
cd /release
bash install-enigma-sensor.sh </dev/null
installer_exit=$?
CONTAINER
)"
$INSTALL_MARKS
$CAPTURE_CHECK
snapshot after
echo \"MARK system_zeek_after=\$(/opt/zeek/bin/zeek --version 2>&1 | head -n 1)\""

# run_upgrade <image> <old zeek dir> <stub version> <stub depends> <shape> <label>
#             <system zeek line> <expected zeek packages...>
# Each expected package is a "<name>=<version>" that must still be fully installed.
run_upgrade() {
  local image=$1 old_dir=$2 stub_version=$3 stub_depends=$4 shape=$5 label=$6 system_zeek=$7
  shift 7
  local script out status=0 pkgs_after pkg
  script="$(old_host_setup "$stub_version" "$stub_depends" "$shape")
$UPGRADE_BODY"
  echo "=== $label on $image ==="
  out=$(run_install_container "$image" -v "$old_dir:/old:ro" <<<"$script" 2>&1) || status=$?
  printf '%s\n' "$out"
  if [ "$status" -ne 0 ]; then
    fail "$label $image: container run completed" "docker run exited $status"
  fi
  expect_mark "$out" before_sensor "$stub_version" "$label $image: the earlier release's sensor package is installed"
  expect_mark "$out" system_zeek_before "$system_zeek" "$label $image: the earlier release's Zeek is installed"
  check_install "$out" "$label $image"
  expect_same "$out" opt_zeek "$label $image: /opt/zeek, including the edited conffiles, is byte-identical"
  expect_same "$out" zeek_pkgs "$label $image: the old Zeek packages are left installed and unchanged"
  expect_same "$out" zeek_manual "$label $image: which Zeek packages are marked manual is unchanged"
  expect_same "$out" holds "$label $image: apt holds are unchanged"
  expect_same "$out" apt_sources "$label $image: apt sources and keys are unchanged"
  expect_mark "$out" system_zeek_after "$system_zeek" "$label $image: /opt/zeek/bin/zeek is unchanged"
  pkgs_after=$(mark_value "$out" zeek_pkgs_after)
  for pkg in "$@"; do
    if grep -qF ";$pkg=ii;" <<<";$pkgs_after"; then
      pass "$label $image: $pkg is still installed"
    else
      fail "$label $image: $pkg is still installed" "zeek_pkgs_after: '${pkgs_after:-<no marker>}'"
    fi
  done
  if grep -q 'left in place, no longer used by the sensor' <<<"$out"; then
    pass "$label $image: installer notes /opt/zeek was left in place"
  else
    fail "$label $image: installer notes /opt/zeek was left in place" "no note in the output"
  fi
  if [ "$shape" = broken ]; then
    if grep -q '^WARNING: apt-get update failed' <<<"$out"; then
      pass "$label $image: installer warns that apt-get update failed and continues"
    else
      fail "$label $image: installer warns that apt-get update failed and continues" \
        "no 'WARNING: apt-get update failed' line; apt may not have treated the source as an error"
    fi
  fi
  check_capture "$out" "$label $image"
}

OBS_ZEEK_PKGS=(zeek=8.0.5-0 zeek-core=8.0.5-0 zeekctl=8.0.5-0 zeek-client=8.0.5-0)
for image in ubuntu:22.04 ubuntu:24.04; do
  run_upgrade "$image" "$OLD_ZEEK_DIR" 1.9.3 "zeek, tcpdump" obs "upgrade from 1.9.3" \
    "/opt/zeek/bin/zeek version 8.0.5" "${OBS_ZEEK_PKGS[@]}"
done
run_upgrade ubuntu:22.04 "$OLD_ZEEK_DIR" 1.9.3 "zeek, tcpdump" broken "upgrade from 1.9.3, broken apt source," \
  "/opt/zeek/bin/zeek version 8.0.5" "${OBS_ZEEK_PKGS[@]}"
run_upgrade ubuntu:24.04 "$LTS_ZEEK_DIR" 1.9.5 "zeek-lts-core | zeek-core, tcpdump" lts "upgrade from 1.9.5" \
  "/opt/zeek/bin/zeek version 8.0.10" \
  zeek-lts-core=8.0.10-0 zeekctl-lts=8.0.10-0 zeek-lts-client=8.0.10-0

# --- Phase 6: cwd independence (22.04 only) ----------------------------------------
# Fails if the installer resolves the sensor package relative to the caller's cwd
# instead of the script's own directory.
echo "=== Phase 6: cwd independence on ubuntu:22.04 ==="
CWD_SCRIPT=$(cat <<'CONTAINER'
apt-get update >/dev/null
cd /
bash /release/install-enigma-sensor.sh
installer_exit=$?
CONTAINER
)"
$INSTALL_MARKS"
out=""
status=0
out=$(run_install_container ubuntu:22.04 <<<"$CWD_SCRIPT" 2>&1) || status=$?
printf '%s\n' "$out"
if [ "$status" -ne 0 ]; then
  fail "cwd independence: container run completed" "docker run exited $status"
fi
check_install "$out" "cwd independence"

# --- Phase 7: Ubuntu 20.04 is refused before apt runs ------------------------------
echo "=== Phase 7: Ubuntu 20.04 is refused ==="
OLD_UBUNTU_SCRIPT=$(cat <<'CONTAINER'
cd /release
bash install-enigma-sensor.sh </dev/null
echo "MARK installer_exit=$?"
if dpkg -s enigma-sensor >/dev/null 2>&1; then echo "MARK sensor=installed"; else echo "MARK sensor=absent"; fi
CONTAINER
)
out=""
out=$(run_install_container ubuntu:20.04 <<<"$OLD_UBUNTU_SCRIPT" 2>&1) || true
printf '%s\n' "$out"
if [ "$(mark_value "$out" installer_exit)" = "1" ] && [ "$(mark_value "$out" sensor)" = "absent" ] \
  && grep -q 'Ubuntu 20.04 is not supported' <<<"$out"; then
  pass "ubuntu 20.04: installer refuses the host and installs nothing"
else
  fail "ubuntu 20.04: installer refuses the host and installs nothing" \
    "exit '$(mark_value "$out" installer_exit)', sensor '$(mark_value "$out" sensor)'"
fi

# --- Phase 8: config values are JSON-escaped (22.04 only) ----------------------
# The API key is written into config.json as a JSON string. A quote or backslash
# in it must not break the file, and a control character is refused. The config
# is decoded on the host with Python's json module, which is strict like Go's.
echo "=== Phase 8: config JSON escaping on ubuntu:22.04 ==="
ESCAPE_KEY='ci-key-"quoted"-back\slash\'
ESCAPE_SCRIPT=$(cat <<'CONTAINER'
apt-get update >/dev/null
cd /release
bash install-enigma-sensor.sh
echo "MARK installer_exit=$?"
echo "MARK config_b64=$(base64 -w0 /etc/enigma-sensor/config.json 2>/dev/null)"
CONTAINER
)
out=""
status=0
out=$(docker run --rm -i \
  --add-host download.opensuse.org:127.0.0.1 \
  -e "ENIGMA_API_KEY=$ESCAPE_KEY" \
  -e "ENIGMA_NETWORK_ID=$TEST_NETWORK_ID" \
  -e DEBIAN_FRONTEND=noninteractive \
  -v "$RELEASE_DIR:/release:ro" \
  ubuntu:22.04 bash -s <<<"$APT_MIRROR_PRELUDE
$ESCAPE_SCRIPT" 2>&1) || status=$?
if [ "$status" -ne 0 ]; then
  printf '%s\n' "$out"
  fail "escaping: container run completed" "docker run exited $status"
fi
if [ "$(mark_value "$out" installer_exit)" = "0" ]; then
  pass "escaping: installer exit status is 0"
else
  printf '%s\n' "$out"
  fail "escaping: installer exit status is 0" "got '$(mark_value "$out" installer_exit)'"
fi
decoded=$(mark_value "$out" config_b64 | base64 -d 2>/dev/null \
  | python3 -c 'import json, sys; c = json.load(sys.stdin); print(c["enigma_api"]["api_key"] == sys.argv[1])' "$ESCAPE_KEY" 2>&1) || true
if [ "$decoded" = "True" ]; then
  pass "escaping: config.json is valid JSON and the key with a quote and backslashes round-trips"
else
  fail "escaping: config.json is valid JSON and the key with a quote and backslashes round-trips" "$decoded"
fi

CNTRL_SCRIPT=$(cat <<'CONTAINER'
apt-get update >/dev/null
cd /release
bash install-enigma-sensor.sh
echo "MARK installer_exit=$?"
if [ -e /etc/enigma-sensor/config.json ]; then echo "MARK config=present"; else echo "MARK config=absent"; fi
CONTAINER
)
out=""
out=$(docker run --rm -i \
  --add-host download.opensuse.org:127.0.0.1 \
  -e "ENIGMA_API_KEY=$(printf 'ci-key\twith-tab')" \
  -e "ENIGMA_NETWORK_ID=$TEST_NETWORK_ID" \
  -e DEBIAN_FRONTEND=noninteractive \
  -v "$RELEASE_DIR:/release:ro" \
  ubuntu:22.04 bash -s <<<"$APT_MIRROR_PRELUDE
$CNTRL_SCRIPT" 2>&1) || true
if [ "$(mark_value "$out" installer_exit)" != "0" ] && [ "$(mark_value "$out" config)" = "absent" ] \
  && grep -q 'contains control characters' <<<"$out"; then
  pass "escaping: a key with a control character is refused and no config is written"
else
  printf '%s\n' "$out"
  fail "escaping: a key with a control character is refused and no config is written" \
    "exit '$(mark_value "$out" installer_exit)', config '$(mark_value "$out" config)'"
fi

# --- Phase 9: service start under a faked systemd (24.04 only) ----------------
# Containers do not run systemd, so every phase above skips the service step.
# Here /run/systemd/system makes the host look booted with systemd, and stubs in
# /usr/local/sbin (ahead of /usr/bin on PATH) stand in for systemctl and
# journalctl. The systemctl stub logs every call, one per line, and answers
# is-active from a state file, so the runs below assert what postinst and the
# installer asked systemd to do, not how real systemd reacts.
FAKE_SYSTEMD_SETUP=$(cat <<'CONTAINER'
set -e
mkdir -p /run/systemd/system
cat > /usr/local/sbin/systemctl <<'STUB'
#!/bin/sh
echo "$*" >> /tmp/systemctl.log
for arg in "$@"; do
  if [ "$arg" = "is-active" ]; then
    state=$(cat /tmp/systemctl.state 2>/dev/null || echo inactive)
    case " $* " in
      *" --quiet "*|*" -q "*) ;;
      *) echo "$state" ;;
    esac
    [ "$state" = "active" ]
    exit
  fi
done
exit 0
STUB
cat > /usr/local/sbin/journalctl <<'STUB'
#!/bin/sh
echo "ci-journal-stub: enigma-sensor service log line"
STUB
chmod 755 /usr/local/sbin/systemctl /usr/local/sbin/journalctl
# apt runs maintainer scripts with its own PATH, which leaves out /usr/local/sbin.
echo 'DPkg::Path "/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin";' > /etc/apt/apt.conf.d/99ci-stub-path
: > /tmp/systemctl.log
apt-get update >/dev/null
set +e
CONTAINER
)

# Reads the systemctl calls a run logged under one prefix out of captured output.
systemctl_calls() {
  printf '%s\n' "$1" | sed -n "s/^$2 //p"
}

# postinst passes enigma-sensor.service and the installer passes enigma-sensor,
# so these match either. "(^| )start" keeps "restart" from counting as "start".
UNIT_RE='enigma-sensor(\.service)?( |$)'
ENABLE_RE="(^| )enable $UNIT_RE"
START_RE="(^| )start $UNIT_RE"
RESTART_RE="(^| )restart $UNIT_RE"
RESET_RE="(^| )reset-failed $UNIT_RE"

# Case 1: dpkg -i alone, no config. The package's dependencies (Ubuntu 24.04 names)
# are installed first so dpkg can configure it.
echo "=== Phase 9: dpkg -i with no config on ubuntu:24.04 (faked systemd) ==="
DPKG_ONLY_SCRIPT="$FAKE_SYSTEMD_SETUP"$(cat <<'CONTAINER'

# Retried after a fresh apt-get update for the same reason as old_host_setup.
n=1
until apt-get install -y --no-install-recommends tcpdump libpcap0.8t64 libssl3t64 libmaxminddb0 libzmq5 libkrb5-3 >/dev/null; do
  [ $n -lt 3 ] || break
  n=$((n + 1)); sleep 10; apt-get update >/dev/null
done
if [ -e /etc/enigma-sensor/config.json ]; then echo "MARK config=present"; else echo "MARK config=absent"; fi
dpkg -i /release/*.deb
echo "MARK dpkg_exit=$?"
sed 's/^/SYSTEMCTL /' /tmp/systemctl.log
CONTAINER
)
out=""
status=0
out=$(run_install_container ubuntu:24.04 <<<"$DPKG_ONLY_SCRIPT" 2>&1) || status=$?
printf '%s\n' "$out"
if [ "$status" -ne 0 ]; then
  fail "dpkg only: container run completed" "docker run exited $status"
fi
calls=$(systemctl_calls "$out" SYSTEMCTL)
if [ "$(mark_value "$out" config)" = "absent" ] && [ "$(mark_value "$out" dpkg_exit)" = "0" ]; then
  pass "dpkg only: the sensor package installs with no config present"
else
  fail "dpkg only: the sensor package installs with no config present" \
    "config '$(mark_value "$out" config)', dpkg exit '$(mark_value "$out" dpkg_exit)'"
fi
if grep -Eq "$ENABLE_RE" <<<"$calls"; then
  pass "dpkg only: postinst enables the service"
else
  fail "dpkg only: postinst enables the service" "no 'enable enigma-sensor' call logged"
fi
if grep -Eq "$START_RE" <<<"$calls"; then
  fail "dpkg only: postinst does not start the service without a config" \
    "a 'start enigma-sensor' call was logged"
else
  pass "dpkg only: postinst does not start the service without a config"
fi

# Cases 2 and 4: a fresh install with a healthy service, then a re-run on the
# same host. A same-version re-run leaves the package alone and never runs
# postinst, so the re-run installs a copy of the deb with a bumped version:
# that is the upgrade path, where prerm stops the service and postinst, with
# the config now present, starts it again.
echo "=== Phase 9: fresh install and upgrade on ubuntu:24.04 (faked systemd) ==="
HEALTHY_SCRIPT="$FAKE_SYSTEMD_SETUP"$(cat <<'CONTAINER'

echo active > /tmp/systemctl.state
cd /release
bash install-enigma-sensor.sh </dev/null
echo "MARK installer_exit=$?"
sed 's/^/SYSTEMCTL_FRESH /' /tmp/systemctl.log
echo "MARK config_sum_before=$(sha256sum /etc/enigma-sensor/config.json 2>&1 | cut -d' ' -f1)"

cp -a /release /tmp/release
rm -f /tmp/release/*.deb
dpkg-deb -R /release/*.deb /tmp/sensor-pkg
sed -i 's/^Version: .*/&+citest1/' /tmp/sensor-pkg/DEBIAN/control
dpkg-deb --build /tmp/sensor-pkg /tmp/release/enigma-sensor-upgrade_amd64.deb >/dev/null
: > /tmp/systemctl.log
cd /tmp/release
bash install-enigma-sensor.sh </dev/null
echo "MARK rerun_exit=$?"
sed 's/^/SYSTEMCTL_RERUN /' /tmp/systemctl.log
echo "MARK config_sum_after=$(sha256sum /etc/enigma-sensor/config.json 2>&1 | cut -d' ' -f1)"
echo "MARK sensor_version=$(dpkg -s enigma-sensor 2>&1 | sed -n 's/^Version: //p')"
CONTAINER
)
out=""
status=0
out=$(run_install_container ubuntu:24.04 <<<"$HEALTHY_SCRIPT" 2>&1) || status=$?
printf '%s\n' "$out"
if [ "$status" -ne 0 ]; then
  fail "service healthy: container run completed" "docker run exited $status"
fi

installer_exit=$(mark_value "$out" installer_exit)
if [ "$installer_exit" = "0" ]; then
  pass "service healthy: installer exit status is 0"
else
  fail "service healthy: installer exit status is 0" "got '${installer_exit:-<no marker>}'"
fi

# The success line must come from the first run, before any re-run output.
fresh_out=$(printf '%s\n' "$out" | sed '/^MARK installer_exit=/q')
if grep -qF 'Enigma Sensor installed and configured.' <<<"$fresh_out"; then
  pass "service healthy: installer prints the success line"
else
  fail "service healthy: installer prints the success line" \
    "no 'Enigma Sensor installed and configured.' before the first exit marker"
fi

calls=$(systemctl_calls "$out" SYSTEMCTL_FRESH)
reset_line=$(grep -m 1 -nE "$RESET_RE" <<<"$calls" | cut -d: -f1)
restart_line=$(printf '%s\n' "$calls" | grep -nE "$RESTART_RE" | tail -n 1 | cut -d: -f1)
if [ -n "$reset_line" ] && [ -n "$restart_line" ] && [ "$reset_line" -lt "$restart_line" ]; then
  pass "service healthy: installer runs reset-failed before restart"
else
  fail "service healthy: installer runs reset-failed before restart" \
    "reset-failed at call '${reset_line:-<none>}', restart at call '${restart_line:-<none>}'"
fi

# On a fresh host the package installs before the installer writes the config,
# so postinst must not start the service (that start is what crash-looped).
# The enable check proves postinst reached the stub, so the start check is not vacuous.
if ! grep -Eq "$ENABLE_RE" <<<"$calls"; then
  fail "service healthy: postinst does not start the service on a fresh host" \
    "no 'enable enigma-sensor' call logged, so postinst never reached the stub"
elif grep -Eq "$START_RE" <<<"$calls"; then
  fail "service healthy: postinst does not start the service on a fresh host" \
    "a 'start enigma-sensor' call was logged"
else
  pass "service healthy: postinst does not start the service on a fresh host"
fi

rerun_exit=$(mark_value "$out" rerun_exit)
if [ "$rerun_exit" = "0" ]; then
  pass "re-run: installer exit status is 0"
else
  fail "re-run: installer exit status is 0" "got '${rerun_exit:-<no marker>}'"
fi

sensor_version=$(mark_value "$out" sensor_version)
if [ "$sensor_version" = "${SENSOR_VERSION}+citest1" ]; then
  pass "re-run: the sensor package was upgraded"
else
  fail "re-run: the sensor package was upgraded" "got version '${sensor_version:-<none>}'"
fi

calls=$(systemctl_calls "$out" SYSTEMCTL_RERUN)
if grep -Eq "$START_RE" <<<"$calls"; then
  pass "re-run: postinst starts the service when the config exists"
else
  fail "re-run: postinst starts the service when the config exists" \
    "no 'start enigma-sensor' call logged during the upgrade"
fi

config_sum_before=$(mark_value "$out" config_sum_before)
config_sum_after=$(mark_value "$out" config_sum_after)
if [ "${#config_sum_before}" = "64" ] && [ "$config_sum_before" = "$config_sum_after" ]; then
  pass "re-run: /etc/enigma-sensor/config.json is unchanged"
else
  fail "re-run: /etc/enigma-sensor/config.json is unchanged" \
    "sha256 before '${config_sum_before:-<none>}', after '${config_sum_after:-<none>}'"
fi

# Case 3: the service does not stay up. The installer must fail, show the
# journal, and not claim success.
echo "=== Phase 9: service fails to start on ubuntu:24.04 (faked systemd) ==="
FAILING_SCRIPT="$FAKE_SYSTEMD_SETUP"$(cat <<'CONTAINER'

echo failed > /tmp/systemctl.state
cd /release
bash install-enigma-sensor.sh </dev/null
echo "MARK installer_exit=$?"
CONTAINER
)
out=""
status=0
out=$(run_install_container ubuntu:24.04 <<<"$FAILING_SCRIPT" 2>&1) || status=$?
printf '%s\n' "$out"
if [ "$status" -ne 0 ]; then
  fail "service failing: container run completed" "docker run exited $status"
fi

installer_exit=$(mark_value "$out" installer_exit)
if [ -n "$installer_exit" ] && [ "$installer_exit" != "0" ]; then
  pass "service failing: installer exits nonzero"
else
  fail "service failing: installer exits nonzero" "got '${installer_exit:-<no marker>}'"
fi

if grep -qF 'ci-journal-stub: enigma-sensor service log line' <<<"$out"; then
  pass "service failing: installer prints the service journal"
else
  fail "service failing: installer prints the service journal" \
    "the journalctl stub's line is not in the output"
fi

if grep -qF 'Enigma Sensor installed and configured.' <<<"$out"; then
  fail "service failing: installer does not print the success line" \
    "'Enigma Sensor installed and configured.' is in the output"
else
  pass "service failing: installer does not print the success line"
fi

# --- Summary -----------------------------------------------------------------
echo "=== Summary ==="
if [ "$FAILURES" -ne 0 ]; then
  echo "$FAILURES check(s) failed."
  exit 1
fi
echo "All checks passed."

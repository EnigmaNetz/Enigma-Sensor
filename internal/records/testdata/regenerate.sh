#!/usr/bin/env bash
# Regenerates the records package's parity fixtures: one synthetic capture, run through Zeek
# twice with the sensor's embedded scripts, once writing tab-separated logs (the current upload
# format) and once writing JSON logs (LogAscii::use_json=T). -D makes Zeek's uids identical
# across the two runs so records can be compared one to one.
#
# Runs the same Zeek the Linux sensor bundles, staged from the vendored package into a temporary
# directory (needs dpkg-deb and Zeek's shared libraries), or ZEEK=<prefix>/bin/zeek for another
# Zeek in the same layout. Zeek's search paths are pointed at that prefix the way the sensor
# does, so a system Zeek elsewhere cannot leak in. Run from the repository root:
#   bash internal/records/testdata/regenerate.sh
set -euo pipefail

here="internal/records/testdata"
scripts="internal/processor/common/zeekscripts"
logs=(conn.log dns.log dhcp.log ja3_ja4.log ja4s.log)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [ -z "${ZEEK:-}" ]; then
  bash installer/linux/zeek/stage-bundle.sh installer/linux/zeek/ubuntu-22.04 "$work/zeek"
  ZEEK="$work/zeek/bin/zeek"
fi
ZEEK="$(realpath "$ZEEK")"
root="$(dirname "$(dirname "$ZEEK")")"
share="$root/share/zeek"
unset ZEEK_PLUGIN_ACTIVATE
export ZEEKPATH=".:$share:$share/policy:$share/site:$share/builtin-plugins:$share/builtin-plugins/Zeek_AF_Packet"
export ZEEK_PLUGIN_PATH="$root/lib/zeek/plugins"
export ZEEK_SPICY_MODULE_PATH="$root/lib/zeek/spicy"

go run "./$here/genpcap" "$here/synthetic.pcap"
pcap="$(realpath "$here/synthetic.pcap")"
dhcp_script="$(realpath "$scripts/dhcp-fingerprint.zeek")"
ja3_script="$(realpath "$scripts/ja3-ja4-fingerprinting.zeek")"

for format in tsv json; do
  mkdir -p "$work/$format" "$here/$format"
  extra=()
  if [ "$format" = json ]; then extra=(LogAscii::use_json=T); fi
  # ${extra[@]+...} keeps an empty array from failing set -u on bash older than 4.4.
  (cd "$work/$format" && "$ZEEK" -D -C -r "$pcap" "$dhcp_script" "$ja3_script" ${extra[@]+"${extra[@]}"})
  for log in "${logs[@]}"; do cp "$work/$format/$log" "$here/$format/$log"; done
done

# 0006. Bundle Zeek in the Linux package

Status: Accepted

Date: 2026-12-03

## Context

The Linux sensor ran the system Zeek at `/opt/zeek/bin/zeek`, which the installer put there with
apt from bundled packages, falling back to the OpenSUSE Build Service (OBS) `security:zeek`
repository. The sensor package depended on `zeek-lts-core | zeek-core`. That left the Zeek version
to the host's apt state. On one customer host, an `apt upgrade` pulled Zeek 9.0.1 from an OBS
source a previous installer had left configured. Zeek 9.0.1 rejected the sensor's JA3/JA4 script,
and captures stopped. Pinning and holds only narrow that risk: any system Zeek, its scripts, its
plugins, its Spicy modules or `ZEEK*` variables in the environment can still change what the
sensor runs.

## Decision

- The `enigma-sensor` `.deb` carries Zeek 8.0.10 at `/usr/local/lib/enigma-sensor/zeek` (`bin/zeek`,
  `share/zeek/`, empty `lib/zeek/plugins/` and `lib/zeek/spicy/`). `installer/linux/zeek/stage-bundle.sh`
  builds it at package build time by unpacking (`dpkg-deb -x`, not installing) the one vendored
  `installer/linux/zeek/ubuntu-22.04/zeek-lts-core_8.0.10-0_amd64.deb`, after checking its SHA-256
  and that the staged `zeek --version` reports 8.0.10. The Linux binary archive and the Docker
  image carry the same bundle in the same layout.
- `internal/zeekruntime` resolves the bundle relative to the sensor binary, at
  `<binary dir>/../lib/enigma-sensor/zeek`, and runs Zeek with `ZEEKPATH`, `ZEEK_PLUGIN_PATH` and
  `ZEEK_SPICY_MODULE_PATH` pointing at it. Inherited values of those and of `ZEEK_PLUGIN_ACTIVATE`
  are dropped. There is no `/opt/zeek` fallback on Linux; a missing bundle is logged and captures
  are not processed. macOS keeps `/opt/zeek/bin/zeek`.
- `installer/debian/DEBIAN/control` depends only on shared libraries and `tcpdump`.
- `installer/install-enigma-sensor.sh` never installs, removes or changes a system Zeek, apt holds
  or apt sources. It checks the bundled Zeek reports 8.0.10 and notes when `/opt/zeek` was left in
  place. The OBS fallback, the outdated-Zeek warning, exit code 3 and `apt-get install -f` are gone.

## Consequences

- The Zeek version is fixed per sensor release, the same on every Linux host and in Docker,
  whatever the host's apt sources, holds or environment.
- A Zeek upgrade is a sensor release: refresh the vendored package (`installer/linux/zeek/README.md`)
  and reinstall in the field. Upstream Zeek security fixes reach hosts only that way.
- The `.deb` grows by the size of `zeek` and its scripts, and lists Zeek's shared libraries in
  `Depends`. The 22.04 build runs on Ubuntu 22.04 and later and Debian 12 and 13; Ubuntu 20.04
  stays refused.
- On upgraded hosts the old `zeek-core` or `zeek-lts` packages stay installed but unused, and
  `apt autoremove` may offer to remove them. That is the customer's call; the installer does not
  change apt marks.
- The Linux binary archive must be run in place from its extracted tree, and a local Linux build
  needs the bundle staged next to `bin/` (DEVELOPMENT.md).
- Never reintroduce a Zeek package dependency or an `/opt/zeek` fallback on Linux.
  `scripts/test-linux-install.sh` checks a held, poisoned system Zeek is ignored and left unchanged.
- Anything that needs the exit code 3 the installer used to return for an outdated Zeek no longer
  gets it.

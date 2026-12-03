# Bundled Zeek runtime (Linux)

The Linux sensor runs its own Zeek 8.0.10, never a system Zeek. This directory holds the one
vendored package that Zeek comes from and the script that unpacks it.

## Contents

| Path | What it is |
|------|------------|
| `ubuntu-22.04/zeek-lts-core_8.0.10-0_amd64.deb` | The vendored Zeek package |
| `ubuntu-22.04/SHA256SUMS` | Its SHA-256 checksum |
| `stage-bundle.sh` | Unpacks the package into a bundle directory |

## Provenance

Downloaded from the OpenSUSE Build Service (OBS) `security:zeek` project, version 8.0.10-0, from
the `xUbuntu_22.04` channel:

`https://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/amd64/zeek-lts-core_8.0.10-0_amd64.deb`

The project's plain `zeek-core` follows the newest Zeek release (9.0 at the time of writing); the
8.0 line is published as `zeek-lts-*`. OBS keeps only the latest build of each, so an old version
disappears from that URL once superseded. That is why the package is vendored here.

The 22.04 build is used everywhere: the `.deb`, the Linux binary archive and the Docker image. It
needs `libc6 >= 2.34` and `libssl3`, so it runs on Ubuntu 22.04 and later and on Debian 12 and 13.
Ubuntu 20.04 (glibc 2.31, libssl1.1) cannot run it, and the installer refuses that release.

Zeek is BSD-licensed, so redistributing it inside Enigma AI's own package is cleared. The notices
are in `THIRD_PARTY_NOTICES` Part 2 (see `scripts/third-party-notices/`).

## Extract, not install

`stage-bundle.sh <deb-dir> <dest>` never installs the package. It:

1. checks every file in `SHA256SUMS` (`sha256sum -c --strict`) and that the manifest names exactly
   one `zeek-lts-core_8.0.10-*_amd64.deb`;
2. unpacks it with `dpkg-deb -x`, so its maintainer scripts never run;
3. copies only `opt/zeek/bin/zeek` and `opt/zeek/share/zeek/` into `<dest>`, and creates empty
   `lib/zeek/plugins/` and `lib/zeek/spicy/`;
4. sets fixed modes (directories 0755, files 0644, `bin/zeek` 0755);
5. runs the staged `zeek --version` under `env -i PATH=/usr/bin:/bin` (no other environment) and
   fails unless it reports 8.0.10.

The bundle is built in a temporary directory and moved to `<dest>` only after every check passes,
so a failure neither creates nor changes `<dest>`. Step 5 runs the binary, so the build host needs Zeek's
shared libraries (`libmaxminddb0`, `libzmq5`, `libkrb5-3`, `libssl3`, `libpcap`).

Callers:

- `installer/debian/build-deb.sh` stages into `usr/local/lib/enigma-sensor/zeek` in the package.
- `Dockerfile` (and `loadtest/Dockerfile.sensor`) stage into `/usr/local/lib/enigma-sensor/zeek`.
- `build-artifacts-reusable.yml` stages into `lib/enigma-sensor/zeek` in the Linux binary archive.
- `internal/records/testdata/regenerate.sh` stages into a temporary directory.
- For local development, see DEVELOPMENT.md, Run locally.

The `.deb` depends only on Zeek's shared libraries and `tcpdump` (`installer/debian/DEBIAN/control`),
not on any Zeek package. `zeekctl` and `zeek-client` are not shipped: the sensor runs only `zeek`.

## How the sensor runs the bundle

`internal/zeekruntime` finds the bundle at `<directory of the sensor binary>/../lib/enigma-sensor/zeek`
(after resolving symlinks), so `/usr/local/bin/enigma-sensor` uses
`/usr/local/lib/enigma-sensor/zeek`. There is no fallback: if `bin/zeek` is missing or not
executable, the sensor logs an error and no capture is processed. macOS still runs
`/opt/zeek/bin/zeek`.

The `zeek` binary has its build prefix `/opt/zeek` compiled in. Unless told otherwise it would load
scripts, plugins and Spicy modules from a system Zeek at `/opt/zeek`, which can be another version
(for example 9.x) whose files break or replace ours. So the sensor runs Zeek with:

| Variable | Set to | Why |
|----------|--------|-----|
| `ZEEKPATH` | `.`, `share/zeek`, `share/zeek/policy`, `share/zeek/site`, `share/zeek/builtin-plugins` and `share/zeek/builtin-plugins/Zeek_AF_Packet` under the bundle | Zeek's script search path. Without it Zeek reads `/opt/zeek/share/zeek`, so another version's base scripts would fail to parse or change behaviour |
| `ZEEK_PLUGIN_PATH` | the bundle's empty `lib/zeek/plugins` | Without it Zeek loads every plugin in `/opt/zeek/lib/zeek/plugins`, which may be built for another Zeek ABI (application binary interface) and crash or reject the load |
| `ZEEK_SPICY_MODULE_PATH` | the bundle's empty `lib/zeek/spicy` | Without it Zeek loads compiled Spicy modules (`.hlto`) from `/opt/zeek/lib/zeek/spicy`, with the same risk |
| `ZEEK_PLUGIN_ACTIVATE` | removed, not set | An inherited value would force plugins on that the bundle does not have |

Any value of these four inherited from the service environment is dropped first. The env is
built in `internal/zeekruntime/runtime.go`, and `scripts/test-linux-install.sh` Phase 3 proves it
on a host with a poisoned `/opt/zeek` and `ZEEK*` variables set.

The sensor log shows which Zeek runs:

```
[processor] Using Zeek /usr/local/lib/enigma-sensor/zeek/bin/zeek (Zeek root /usr/local/lib/enigma-sensor/zeek)
[processor] Running Zeek: /usr/local/lib/enigma-sensor/zeek/bin/zeek [...]
```

## Verifying

```sh
(cd installer/linux/zeek/ubuntu-22.04 && sha256sum -c SHA256SUMS)
```

## Refresh procedure (new Zeek version)

1. Before choosing the version, compare the fields of the logs the sensor uploads (`conn`, `dns`,
   `dhcp`, `ja3_ja4`, `ja4s`) between the current and new version over the same captures. A field
   with no slot in `sensor_records.proto` is dropped until it is added there.
2. Download `zeek-lts-core_<version>_amd64.deb` from the `xUbuntu_22.04` URL above into
   `ubuntu-22.04/`, delete the old `.deb`, and run `sha256sum zeek-lts-core_*.deb > SHA256SUMS` in
   that directory.
3. Set `ZEEK_VERSION` in `stage-bundle.sh` and `BUNDLED_ZEEK_VERSION` in
   `installer/install-enigma-sensor.sh`, and the version checks in `Dockerfile`,
   `loadtest/Dockerfile.sensor` and `.github/workflows/linux-install-test.yml`.
4. Check the default `ZEEKPATH` the new build reports in `zeek --help` and update `zeekPath` in
   `internal/zeekruntime/runtime.go` to match, with `/opt/zeek` replaced by the bundle root. Do the
   same in `internal/records/testdata/regenerate.sh`.
5. If the new build needs other shared libraries, update `Depends` in
   `installer/debian/DEBIAN/control` and the library lists in `Dockerfile`,
   `loadtest/Dockerfile.sensor` and the CI workflows.
6. Regenerate the records fixtures (`bash internal/records/testdata/regenerate.sh`) and run
   `go test ./...` and `bash scripts/test-linux-install.sh`.
7. Update the Spicy notices (`scripts/third-party-notices/spicy/README.md`), regenerate
   `THIRD_PARTY_NOTICES` with `scripts/third-party-notices/generate.sh`, and update the version in
   `README.md`, `DEVELOPMENT.md` and this file.

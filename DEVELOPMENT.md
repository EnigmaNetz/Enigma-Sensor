# Development

Local development, testing, packaging and releasing for the Enigma AI Sensor. How the sensor works
and how to configure it is in [README.md](README.md).

The sensor is the first step of the platform's data flow: Sensor → Enigma-Publisher (gRPC) →
Pub/Sub in cloud or NATS on-prem → Enigma-Subscriber → warehouse → Enigma-Analytics and the UI.

The default branch is `main`. Branch from it and open pull requests against it.

---

## Prerequisites

- Go 1.27
- Linux, to run the sensor: root, `tcpdump`, and the bundled Zeek staged next to the binary (see
  [Run locally](#run-locally)). It also needs Zeek's shared libraries: `libmaxminddb0`, `libzmq5`
  and `libkrb5-3` (plus `libssl3` and `libpcap`, which most hosts have)
- macOS, to run the sensor: root, `tcpdump`, and Zeek 8.0.x at `/opt/zeek/bin/zeek` (the path is
  fixed in `internal/zeekruntime/resolve_darwin.go`)
- Windows, to run the sensor: an administrator shell. `pktmon` is built in; Npcap is optional. Zeek
  comes from `installer/windows/zeek-runtime-win64.zip`, which the sensor extracts to
  `zeek-windows/` in its working directory on start
- For packaging and the Linux install test: `dos2unix`, `fakeroot`, Docker, and `libmaxminddb0`,
  `libzmq5` and `libkrb5-3`, because staging the bundle runs the bundled `zeek --version`

---

## Run locally

```sh
go mod download
cp config.example.json config.json
```

Edit `config.json`:

- set `network_id` (the placeholder is rejected at startup);
- for uploads, set `enigma_api.api_key` and point `enigma_api.server` at staging:
  `api.staging.getenigma.ai:443`. The default in `config.example.json` is production;
- or set `enigma_api.upload` to `false` to capture and process without uploading.

`config.json` is gitignored. It holds an API key; never commit it.

```sh
go build -o bin/enigma-sensor ./cmd/enigma-sensor
bash installer/linux/zeek/stage-bundle.sh installer/linux/zeek/ubuntu-22.04 lib/enigma-sensor/zeek   # Linux, once
sudo ./bin/enigma-sensor
```

On Linux the sensor runs the Zeek at `<binary dir>/../lib/enigma-sensor/zeek`, so with the binary in
`bin/` the bundle goes in `lib/enigma-sensor/zeek` at the repository root. There is no fallback to
`/opt/zeek`: without the bundle the sensor logs an error and cannot process captures.
`stage-bundle.sh` refuses a destination that is not empty, so delete `lib/enigma-sensor/zeek` before
staging again. Do not commit `lib/`.

On Linux the sensor looks for `/etc/enigma-sensor/config.json` before `./config.json`, so a
machine with an installed sensor uses the installed config.

Paths in `config.example.json` are relative, so logs go to `logs/`, captures and Zeek output to
`captures/zeek_out_<timestamp>/`, and failed uploads to `logs/buffer/`.

To process existing PCAP (packet capture) files instead of capturing, enable `pcap_ingest` (see README) and drop
files into `<watch_dir>/incoming/`.

---

## Test

```sh
go test ./...                      # host platform
go test -race ./...                # what continuous integration (CI) runs
go test -v ./internal/capture/...  # one package
```

Platform code sits behind build tags (`//go:build windows`, `//go:build linux || darwin`), so
`go test` on Linux never compiles the Windows files. You cannot run another platform's tests from
Linux (`GOOS=windows go test` fails with "exec format error"), but you can compile them:

```sh
GOOS=windows GOARCH=amd64 go vet ./...
GOOS=darwin GOARCH=amd64 go vet ./...
```

CI runs the tests natively on each platform.

### Azure flow log integration test

`internal/flowlogs` is tested against a fake blob store. `TestAzurite` also runs the poller
through the real Azure SDK against Azurite, the Azure Storage emulator, writing blobs block by
block the way Network Watcher does, and `TestAzuriteTwoAccounts` reads two containers as two
storage accounts. They are skipped unless the emulator's endpoint and account are
set; the emulator's well-known development account key is in Microsoft's Azurite documentation and
is never committed here:

```sh
docker run -d --rm --name azurite -p 127.0.0.1:10000:10000 \
  mcr.microsoft.com/azure-storage/azurite:3.34.0 azurite-blob --blobHost 0.0.0.0 --skipApiVersionCheck --loose
AZURITE_BLOB_ENDPOINT=http://127.0.0.1:10000/devstoreaccount1 AZURITE_ACCOUNT=devstoreaccount1 \
  AZURITE_ACCOUNT_KEY='<the emulator key>' go test -run TestAzurite -v ./internal/flowlogs
docker stop azurite
```

The sensor itself only signs in to Azure with a managed identity, so a live run needs an Azure VM.

### Linux install test

```sh
bash scripts/test-linux-install.sh
```

Proves the sensor package carries its own Zeek 8.0.10, that the installed sensor processes a capture
with it (including `ja3_ja4` output), and that the installer never installs, removes or changes a
system Zeek: `/opt/zeek`, Zeek packages, apt holds and apt sources must be byte-identical before and
after. The OpenSUSE Build Service (OBS) is blocked in every container. The phases:

- Phase 1: builds the `.deb` and assembles the release zip layout. Checks the package ships the bundled
  `zeek` (mode 0755), its scripts and its plugin directories, installs nothing under `/opt`, and
  names no Zeek package in any relation. Checks that `stage-bundle.sh` refuses a tampered Zeek
  package.
- Phase 2: clean install on `ubuntu:22.04`, `ubuntu:24.04`, `debian:12` and `debian:13`.
- Phase 3: on `ubuntu:22.04`, a host with a held `zeek-core` 9.0.2 stub whose `/opt/zeek` has broken
  scripts, a plugin and a Spicy module, the old OBS apt source, and `ZEEK*` variables pointing at
  all of it. The bundled Zeek must ignore every one.
- Phases 4 and 5: upgrade of hosts an earlier release installed: 1.9.3 (Zeek 8.0.5 `zeek-core`, on 22.04
  and 24.04) and 1.9.5 (Zeek 8.0.10 `zeek-lts-core`, on 24.04), with edited Zeek config files. The
  old packages come from git history.
- Phase 6: the installer finds the package from its own directory, not the caller's working directory.
- Phase 7: Ubuntu 20.04 is refused before apt runs.
- Phase 8: an API key with a quote and backslashes still produces valid JSON, and one with a control
  character is refused.
- Phase 9: service start under a faked systemd on `ubuntu:24.04`: `dpkg -i` with no config, a fresh install
  and upgrade, and a service that fails to start.

### Windows install test

```powershell
pwsh scripts/test-windows-install.ps1
```

Runs the built Windows installer silently (in CI, `windows-install-test.yml` on a disposable
runner) and checks that `config.json` is valid JSON with a key containing a quote and backslashes,
that only SYSTEM and Administrators can access it, and that an upgrade locks down a config an earlier
installer left readable. It installs the sensor service, so run it only on a throwaway machine.

### Load test

`loadtest/` holds a Docker Compose traffic generator. It does not currently run; see
[loadtest/README.md](loadtest/README.md).

---

## CI

CI runs in GitHub Actions.

| Workflow | Trigger | What it does |
| --- | --- | --- |
| `go-test.yml` | Push to `main`, every PR | `go test -v -race ./...` on Ubuntu, Windows and macOS; on Ubuntu, also fails if `THIRD_PARTY_NOTICES` is out of date and, on PRs, enforces coverage (line coverage at or above the floor in `.github/coverage-floors.json`, which can only go up, and 80% on changed lines, measured on Linux only, so Windows-only and macOS-only code isn't covered by either check, and generated `*.pb.go` files don't count); `golangci-lint` (`.golangci.yml`) for Linux, Windows and macOS, failing on any finding |
| `linux-install-test.yml` | Push to `main`, every PR | `scripts/test-linux-install.sh`, then builds the Docker image and checks its bundled Zeek is 8.0.10 and it has no `/opt/zeek` |
| `windows-install-test.yml` | Push to `main`, every PR | Builds the Windows installer and runs `scripts/test-windows-install.ps1` |
| `pr-build-artifacts.yml` | PR labelled `build:windows`, `build:linux`, `build:macos` or `build:all` | Builds installers and binaries as workflow artifacts (kept 7 days) |
| `update-label.yml` | Every PR into `main` | Fails unless the PR has exactly one of `update:optional`, `update:recommended` or `update:security` (see [Release](#release)) |
| `go-build-release.yml` | Any tag push | Fails if the tag does not match `internal/version/version.go`, creates a draft GitHub Release with notes from `scripts/release-notes.sh`, builds everything and attaches it, uploads `SHA256SUMS` and a build provenance attestation for each asset, then publishes the release |
| `proto-drift.yml` | Push to `main`, every PR into `main` | Fails if `internal/api/ingest/sensor_records.proto` or `internal/api/health/sensor_health.proto` differs from Enigma-Publisher's copy on `stage`, read with a scoped GitHub App token |
| `docker-publish.yml` | `v*` tag push | Fails if the tag does not match `version.go`, then builds and pushes `ghcr.io/enigmanetz/enigma-sensor` tagged with the version, `major.minor`, `major` and `latest` |

`pr-build-artifacts.yml` and `go-build-release.yml` both call `build-artifacts-reusable.yml`. There is
no format check in CI; run `gofmt -l .` before opening a PR.

### The upload contract

`internal/api/ingest/sensor_records.proto` is a byte-identical copy of Enigma-Publisher's
`sensor_records.proto` (B1CF-2107). After copying a new version, regenerate the Go code with protoc
3.15 or newer (proto3 `optional` fields) and the plugin versions recorded in the generated files'
headers:

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
protoc -I internal/api/ingest \
  --go_out=internal/api/ingest --go_opt=paths=source_relative \
  --go-grpc_out=internal/api/ingest --go-grpc_opt=paths=source_relative \
  sensor_records.proto
```

### The heartbeat contract

`internal/api/health/sensor_health.proto` is a byte-identical copy of Enigma-Publisher's
`sensor_health.proto` (B1CF-2338). Regenerate it the same way, from its own directory:

```sh
protoc -I internal/api/health \
  --go_out=internal/api/health --go_opt=paths=source_relative \
  --go-grpc_out=internal/api/health --go-grpc_opt=paths=source_relative \
  sensor_health.proto
```

`internal/records/records_test.go` checks that Zeek's JSON logs map to the values the
tab-separated logs gave, on fixtures in `internal/records/testdata`. After a Zeek upgrade or a
change to the embedded scripts, regenerate them and rerun the tests. The script stages the bundled
Zeek into a temporary directory (it needs `dpkg-deb` and Zeek's shared libraries, not a system Zeek):

```sh
bash internal/records/testdata/regenerate.sh
go test ./internal/records/
```

Dependabot opens weekly grouped PRs for GitHub Actions versions.

---

## Package

### Debian package

```sh
cd installer/debian
./build-deb.sh
```

Always rebuilds `bin/enigma-sensor-linux`, then writes `bin/enigma-sensor_<version>_amd64.deb`. The
package installs `/usr/local/bin/enigma-sensor`, the bundled Zeek at
`/usr/local/lib/enigma-sensor/zeek` (staged by `installer/linux/zeek/stage-bundle.sh`) and a systemd
unit. It depends only on shared libraries and `tcpdump`, no Zeek package. It enables the service on install and starts it only when `/etc/enigma-sensor/config.json` exists. It does not write a config; the installer
does.

### Linux release zip

Built in CI only. It holds `install-enigma-sensor.sh`, the `.deb`, `LICENSE` and
`THIRD_PARTY_NOTICES`. It has no Zeek packages: Zeek is inside the `.deb`. See
[installer/linux/zeek/README.md](installer/linux/zeek/README.md).

### Linux binary archive

`enigma-sensor-linux-amd64-<version>.tar.gz` holds `bin/enigma-sensor`, the bundled Zeek under
`lib/enigma-sensor/zeek/`, `LICENSE` and `THIRD_PARTY_NOTICES`. Run the binary in place from the
extracted tree: moving `bin/enigma-sensor` away from `lib/` leaves it without Zeek.

### License and third-party notices

`LICENSE` (PolyForm Internal Use 1.0.0) and `THIRD_PARTY_NOTICES` at the repository root ship in
every release artifact: the Windows installer, the `.deb` (`/usr/share/doc/enigma-sensor/`), the Linux
release zip, the Linux and macOS binary archives, and the Docker image. Only the Windows installer
shows `LICENSE` for acceptance.

Regenerate `THIRD_PARTY_NOTICES` after changing `go.mod` or anything in `scripts/third-party-notices/`
(go-licenses is pinned in the script):

```sh
scripts/third-party-notices/generate.sh
```

The Go section is generated. The Zeek, Spicy, Windows Zeek runtime and NSSM sections are maintained by
hand in `scripts/third-party-notices/`; each subdirectory's README says what to update when the
vendored Linux Zeek package, the Windows Zeek runtime or `nssm.exe` change.

### Windows installer

See [installer/windows/README.md](installer/windows/README.md).

### Docker image

```sh
docker build -t enigma-sensor .
```

`.dockerignore` excludes `installer/` except `installer/linux/zeek/`. A build stage runs
`stage-bundle.sh` on `ubuntu-22.04/` and the image copies the result to
`/usr/local/lib/enigma-sensor/zeek`, the same path as the `.deb`. The image has no `/opt/zeek`.

---

## Release

1. On a branch, run the version bump. It needs a clean working tree and commits the change:

   ```sh
   ./scripts/bump-version.sh patch   # or minor, major
   ```

   It updates `internal/version/version.go`, `installer/debian/DEBIAN/control` and
   `installer/windows/enigma-sensor-installer.iss`. It does not tag.

2. Open a PR and merge it to `main`.
3. Tag the version bump commit `v<version>` (for example `v1.9.5`) and push the tag. That runs
   `go-build-release.yml` and `docker-publish.yml`.

Nobody writes release notes. Every PR into `main` carries one label, chosen by its author:

| Label | Use it for |
| --- | --- |
| `update:optional` | An opt-in feature, or an internal change customers do not need to install (version bumps, CI) |
| `update:recommended` | Fixes or improvements every customer should get |
| `update:security` | A security fix, or a change older sensors will break without |

`scripts/release-notes.sh` lists the PRs merged since the previous tag and ends the notes with
`Update: <highest label among them>`. A PR merged before the labels existed counts as optional. The
previous release's version-bump PR is left out: its merge lands after the previous tag, but its
content shipped in that release. Preview the notes for a range with
`scripts/release-notes.sh v1.11.0 v1.11.1` (needs `gh` signed in).

The last non-empty line of the notes always matches `^Update: (optional|recommended|security)$`.
Enigma-Subscriber will read it to say how urgent an update is (B1CF-2245), so keep that format.

The release stays a draft until every asset, `SHA256SUMS` and the attestations are up, so a failed
build never becomes the latest release. `go-build-release.yml` and `docker-publish.yml` both run
`scripts/ci/check-tag-version.sh` first, so a tag that does not match `version.go` publishes
nothing.

Sensors in the field update only when someone reinstalls them, so older versions stay in use for a
long time. Keep the upload format backward compatible.

# Enigma AI Sensor

The Enigma AI Sensor captures network traffic, turns it into Zeek logs on the host, and uploads those
logs to Enigma AI over gRPC (gRPC Remote Procedure Calls) with TLS (Transport Layer Security).
Packets never leave the host; only the Zeek logs do.

It runs in a loop:

1. **Capture** one window of traffic (60 seconds by default) into a PCAP (packet capture) file:
   `tcpdump` on Linux and macOS; Npcap on Windows when it is installed, otherwise the built-in
   `pktmon`.
2. **Process** the PCAP with Zeek into five logs: connections (`conn`), DNS (Domain Name System)
   lookups (`dns`), DHCP (Dynamic Host Configuration Protocol) leases (`dhcp`), and JA3/JA4 TLS
   client fingerprints (`ja3_ja4`) and JA4S server fingerprints (`ja4s`).
3. **Filter** out any record that touches an excluded subnet, if configured.
4. **Upload** the records to the Enigma AI API, then delete the PCAP.

For development, building and releasing, see [DEVELOPMENT.md](DEVELOPMENT.md).

---

## Supported platforms

| Platform | How to install |
| --- | --- |
| Ubuntu 22.04 and 24.04 LTS (long-term support) | Release zip with installer (recommended) |
| Windows 10 1809 or later | Windows installer |
| Other Linux distributions | Docker image |
| macOS | Release binary only; you install Zeek yourself |

Ubuntu 20.04 is not supported: it is end of life and ships glibc 2.31 and libssl1.1, below Zeek
8.0's `libc6 >= 2.34` and `libssl3` requirements. The installer refuses to run there. Use Docker on
20.04 hosts.

---

## Requirements

Size the sensor to the peak traffic volume it will inspect. The table below lists a bare-minimum
floor plus three recommended tiers aligned to common network link speeds.

| Tier                    | Cores | RAM   | Disk   |
|-------------------------|-------|-------|--------|
| Minimum                 | 2     | 4 GB  | 20 GB  |
| Small (up to 100 Mbps)  | 4     | 8 GB  | 100 GB |
| Medium (up to 1 Gbps)   | 8     | 16 GB | 500 GB |
| Large (up to 10 Gbps)   | 16    | 32 GB | 1 TB   |

Disk figures are general guidance and are not tied to a specific retention window. Large
deployments should tune `capture.retention_hours` to keep local disk usage minimal.

**Network**: one NIC (network interface card) for management plus one capture source: a SPAN
(Switched Port Analyzer) or mirror port, a network TAP (Test Access Point), or a NIC in promiscuous
mode. On Windows, Npcap is strongly recommended: `pktmon` only sees traffic that this computer
itself sends or receives.

**Platform guidance**: Linux is the preferred platform for production deployments; Windows with
Npcap is supported across all sizing tiers.

The sensor needs outbound access to the API server on port 443.

---

## Install

Every install needs two values:

- **API key**: from the Enigma AI dashboard.
- **Network ID**: a name for the network this sensor watches, for example `HQ-Firewall-01`.
  1 to 64 characters; letters, numbers, spaces, hyphens and underscores; must start and end with a
  letter or number.

### Linux (Ubuntu)

1. Download `enigma-sensor-<version>-linux-release.zip` from
   [GitHub Releases](https://github.com/EnigmaNetz/Enigma-Sensor/releases/latest).
2. Unzip it and run the installer:

```sh
sudo ENIGMA_NETWORK_ID="HQ-Firewall-01" bash install-enigma-sensor.sh
```

The installer prompts for anything not passed: the API key (input hidden) and the Network ID. For an
unattended install, pass `ENIGMA_API_KEY` the same way. `ENIGMA_API_URL` overrides the server
(default `api.enigmaai.net:443`). Put the variables after `sudo`: sudo drops variables exported
before it.

The installer:

- installs the `enigma-sensor` package with apt, a systemd service that starts at boot. The package
  carries its own Zeek 8.0.10 at `/usr/local/lib/enigma-sensor/zeek` and depends only on `tcpdump`
  and shared libraries from the distribution repositories, so no third-party package repository is
  needed;
- checks that the bundled Zeek reports version 8.0.10, and stops and disables the service and exits
  non-zero if it does not;
- never installs, removes or changes a system Zeek, its packages, apt holds or apt sources. If
  `/opt/zeek` exists, the installer notes that it was left in place and is no longer used, and
  lists any installed Zeek packages with the command to remove them. If the OpenSUSE Zeek apt
  source is still configured, it says so, since that source can upgrade a system Zeek to a new
  major version;
- writes `/etc/enigma-sensor/config.json` if it does not already exist, readable only by root
  (mode 0600, also applied to an existing config), then restarts the service and checks that it is
  running; if it is not, it prints the service's last log lines and exits non-zero.

Re-running the installer upgrades the sensor and keeps the existing config. On a host an earlier
release installed, the old `zeek-core` or `zeek-lts` packages stay installed. The sensor no longer
depends on them, so `apt autoremove` may offer to remove them; whether to do so is your choice.

The sensor runs only its bundled Zeek, found relative to its own binary, and never `/opt/zeek`. It
points Zeek's script, plugin and Spicy module paths at the bundle, so a system Zeek cannot leak in.
If the bundle is missing, the sensor logs an error and cannot process captures; reinstall the
package. The log names the Zeek it uses:
`[processor] Using Zeek /usr/local/lib/enigma-sensor/zeek/bin/zeek (Zeek root /usr/local/lib/enigma-sensor/zeek)`.

| | Path |
| --- | --- |
| Binary | `/usr/local/bin/enigma-sensor` |
| Bundled Zeek | `/usr/local/lib/enigma-sensor/zeek` |
| Config | `/etc/enigma-sensor/config.json` |
| Log | `/var/log/enigma-sensor/enigma-sensor.log` |
| Captures | `/var/lib/enigma-sensor/captures` |
| Buffered uploads | `/logs/buffer` (the default `logs/buffer`, resolved from the service's working directory `/`) |

```sh
sudo systemctl status enigma-sensor
sudo systemctl restart enigma-sensor    # after editing config.json
sudo journalctl -u enigma-sensor -f
```

### Windows

Run `enigma-sensor-windows-<version>.exe` from
[GitHub Releases](https://github.com/EnigmaNetz/Enigma-Sensor/releases/latest) as an administrator.

- On a fresh install it asks for the API key and Network ID and writes
  `C:\ProgramData\EnigmaSensor\config.json`. An existing config is kept.
- If Npcap is not installed, it offers to download Npcap and launch its installer (unchecked by
  default). Without Npcap the sensor falls back to `pktmon`.
- It installs to `C:\Program Files (x86)\EnigmaSensor` and registers the `EnigmaSensor` service (managed
  by NSSM, the Non-Sucking Service Manager), set to start automatically.

The sensor writes its log twice:

- `C:\ProgramData\EnigmaSensor\logs\enigma-sensor.log`: the service's console output. NSSM
  rotates it once it passes 50 MB, checked at service start and while running, renaming the old
  file with a timestamp.
  The sensor deletes rotated files older than `logging.log_retention_days`.
- `C:\Program Files (x86)\EnigmaSensor\logs\enigma-sensor.log`: the sensor's own rotated log.

```powershell
Restart-Service EnigmaSensor    # after editing config.json
```

On Windows, `capture.interface` takes `pktmon` component IDs (from `pktmon comp list`) or `any`.
The sensor maps those IDs to Npcap devices when Npcap is in use.

### Docker (any Linux distribution)

```sh
docker run -d \
  --name enigma-sensor \
  --network=host \
  --restart=unless-stopped \
  -e ENIGMA_API_KEY=YOUR_API_KEY \
  -e ENIGMA_NETWORK_ID="HQ-Firewall-01" \
  -v /var/log/enigma-sensor:/var/log/enigma-sensor \
  ghcr.io/enigmanetz/enigma-sensor:latest
```

`--network=host` is required so the sensor sees the host's interfaces. The container runs as root so
`tcpdump` can capture. The image is based on Ubuntu 24.04 and carries the same bundled Zeek 8.0.10 as the
Linux package, at the same path (`/usr/local/lib/enigma-sensor/zeek`). It has no `/opt/zeek`.

The container builds its config from `config.example.json` plus environment variables:

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `ENIGMA_API_KEY` | Yes | | API key (alias for `SENSOR_ENIGMA_API_API_KEY`) |
| `ENIGMA_NETWORK_ID` | No | `enigma-sensor-docker` | Network ID (alias for `SENSOR_NETWORK_ID`) |
| `ENIGMA_API_URL` | No | `api.enigmaai.net:443` | API server (alias for `SENSOR_ENIGMA_API_SERVER`) |

Any other setting uses the `SENSOR_*` pattern described in Configuration. Logs go to
`/var/log/enigma-sensor` and captures to `/var/lib/enigma-sensor/captures` inside the container.

```sh
docker logs -f enigma-sensor
```

### macOS

Download `enigma-sensor-macos-<version>.tar.gz` (amd64) from the release and extract the
`enigma-sensor-darwin-<version>` binary. There is no installer:

- install Zeek 8.0.x so that it is at `/opt/zeek/bin/zeek` (the path is fixed; only Linux bundles
  its own Zeek);
- make sure `tcpdump` is available and run the sensor as root;
- put `config.json` in the working directory (copy `config.example.json`).

### Verifying a download

Every release after v1.9.5 publishes a `SHA256SUMS` file and a build provenance attestation for
each asset. The attestation shows the file was published by this repository's release workflow.

To check the checksum, download `SHA256SUMS` next to the asset, then:

```sh
sha256sum --check --ignore-missing SHA256SUMS                        # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS                    # macOS
```

On Windows, in PowerShell (prints `True` when the file matches):

```powershell
$f = 'enigma-sensor-windows-<version>.exe'
$expected = ((Get-Content SHA256SUMS | Where-Object { $_.EndsWith("  $f") }) -split ' ')[0]
(Get-FileHash $f -Algorithm SHA256).Hash -eq $expected
```

To check the attestation, with the [GitHub CLI](https://cli.github.com/) signed in to any GitHub
account (`gh auth login`):

```sh
gh attestation verify <downloaded file> --repo EnigmaNetz/Enigma-Sensor \
  --signer-workflow EnigmaNetz/Enigma-Sensor/.github/workflows/go-build-release.yml
```

The Windows installer is not yet code-signed, so Windows may still warn that the publisher is
unknown.

---

## Sending data to an on-prem Enigma AI install

The sensor is the same for cloud and on-prem; only the server and certificate change.

The on-prem installer sets up one sensor on the Enigma AI host itself. For each additional sensor:

1. Take the API key from `secrets/sensor_keys` on the Enigma AI host: the part before the colon.
2. Set `enigma_api.server` to that host's name on port 443, for example
   `enigma.acme.internal:443`. The name must resolve from the sensor and match the certificate.
3. If the host still uses its generated self-signed certificate (`nginx/certs/server.crt` in the
   install directory), copy that certificate to the sensor and set `enigma_api.ca_cert_file` to
   its path. Without it the TLS handshake fails and the sensor keeps retrying while appearing to
   run.

For the Linux installer, pass `ENIGMA_API_URL=enigma.acme.internal:443` after `sudo`, then add
`ca_cert_file` to `/etc/enigma-sensor/config.json` and restart the service. For Docker, mount the
certificate and set `SENSOR_ENIGMA_API_CA_CERT_FILE` to its path inside the container.

---

## Configuration

Settings live in `config.json`. The sensor reads the first file it finds:

- Linux and macOS: `/etc/enigma-sensor/config.json`, then `./config.json`
- Windows: `C:\ProgramData\EnigmaSensor\config.json`, then `./config.json`

Invalid values stop the sensor at startup with a message naming the field. The placeholder
`network_id` from `config.example.json` is rejected.

| Setting | Default | Description |
| --- | --- | --- |
| `network_id` | none (required) | Network ID, see Install |
| `enigma_api.server` | `api.enigmaai.net:443` | API server, `host:port` |
| `enigma_api.api_key` | none | API key. Without it (or with `upload: false`) the sensor captures and processes but uploads nothing |
| `enigma_api.upload` | `false` | Upload logs. The installers set `true` |
| `enigma_api.ca_cert_file` | none | PEM (Privacy-Enhanced Mail format) CA (certificate authority) certificate to trust instead of the system store; for on-prem |
| `enigma_api.max_payload_size_mb` | `25` | Records larger than this (uncompressed) are split and uploaded in several requests. Capped at 96 |
| `capture.enabled` | `true` | Run live capture. `false` suits a sensor that only reads Azure flow logs or ingests PCAP files, which then needs no capture interface; one of those must be enabled |
| `capture.interface` | `any` | Interface to capture on, or a comma-separated list. On Linux and macOS, several named interfaces are captured separately and merged by timestamp. They must share a link type (for example, all Ethernet). If they do not, the sensor logs the error and exits, and the service manager restarts it into the same error, so nothing is uploaded until `capture.interface` is fixed |
| `capture.window_seconds` | none | Length of each capture window. The installers and example config use `60` |
| `capture.loop` | `false` | Keep capturing. `false` runs one window and exits. The installers set `true` |
| `capture.output_dir` | none | Working directory for captures and Zeek output |
| `capture.retention_hours` | `log_retention_days` × 24 | How long Zeek output folders are kept after upload. `0` deletes them straight after upload. Maximum 720. The PCAP itself is always deleted after processing |
| `capture.max_processing_workers` | `10` | PCAPs processed at once (1 to 20). Up to the same number of captures can wait in a queue; when the queue is full, a new capture is dropped with a warning |
| `zeek.sampling_percentage` | `100` | Share of `conn` and `dns` records kept, chosen at random. `0` is treated as `100` |
| `zeek.excluded_subnets` | empty | Comma-separated CIDR (Classless Inter-Domain Routing) blocks, for example `10.0.0.0/8,172.20.10.0/24`. Any record whose addresses (including DNS answers) fall inside one is removed before upload. If filtering fails, nothing from that capture is uploaded |
| `buffering.dir` | `logs/buffer` | Where uploads that failed are kept for retry. Relative paths resolve from the working directory |
| `buffering.max_age_hours` | `2` | Buffered uploads older than this are discarded |
| `buffering.max_size_mb` | `500` | Most disk space all buffered uploads together may use (10 to 1048576). When a new one would go over, the oldest are deleted first |
| `buffering.min_free_mb` | `1024` | Free disk space buffering must leave on the buffer's volume (1 to 1048576). When a new upload would go under, the oldest buffered uploads are deleted first |
| `logging.file` | none | Log file. Output always also goes to the console |
| `logging.max_size_mb` | `50` | Rotate the log at this size (10 to 500) |
| `logging.log_retention_days` | `7` | Days to keep rotated logs (1 to 30) |
| `logging.max_backups` | `5` | Rotated logs to keep (1 to 10) |
| `pcap_ingest.*` | disabled | Offline PCAP processing, see below |
| `azure_flow_logs.*` | disabled | Azure VNet flow log reading, see below |
| `diagnostics.allow_remote_request` | `false` | Let Enigma request a diagnostics bundle from this sensor. The sensor reports this setting in its heartbeat; it cannot be turned on remotely |

### Environment variable overrides

Every setting can be overridden with `SENSOR_<SECTION>_<FIELD>` in upper case; top-level fields use
`SENSOR_<FIELD>`. For example, `logging.max_size_mb` becomes `SENSOR_LOGGING_MAX_SIZE_MB`,
`zeek.excluded_subnets` becomes `SENSOR_ZEEK_EXCLUDED_SUBNETS` and `network_id` becomes
`SENSOR_NETWORK_ID`. Overrides apply on top of `config.json` and are validated the same way.

### Uploading PCAP files instead of live capture

With `pcap_ingest.enabled: true`, the sensor also watches a directory for `.pcap` and `.pcapng`
files and runs them through the same processing and upload. Live capture keeps running alongside it.

| Setting | Default | Description |
| --- | --- | --- |
| `pcap_ingest.watch_dir` | none (required when enabled) | Directory to watch |
| `pcap_ingest.poll_interval_seconds` | `10` | How often to look for new files (1 to 300) |
| `pcap_ingest.file_stable_seconds` | `5` | A file must stop growing for this long before it is picked up (1 to 60) |

Drop files into `<watch_dir>/incoming/`. They move to `processing/`, then to `processed/` or
`failed/`. Nothing cleans up `processed/`, so remove old files yourself.

### Reading Azure VNet flow logs

Some Azure VMs cannot be captured: a VM behind a Standard public load balancer loses traffic when
it is added to a virtual network TAP (terminal access point). For those VMs the sensor can instead
read the VNet (virtual network) flow logs that Azure Network Watcher writes to a storage account,
turn them into Zeek `conn` records, and upload them the same way as a capture's. With
`azure_flow_logs.enabled: true` this runs alongside live capture, so one sensor can cover VMs
reached through a virtual network TAP and VMs that need flow logs; set `capture.enabled: false`
for a sensor that only reads flow logs.

In Azure:

1. Turn on VNet flow logs, written to a storage account. Next to a virtual network TAP, turn them
   on only for the network interfaces of the VMs the TAP cannot cover: see
   [Flow logs next to a virtual network TAP](#flow-logs-next-to-a-virtual-network-tap). Subnet or
   virtual network scope suits a network where no VM is covered by a TAP.
2. Give the VM the sensor runs on a managed identity, and grant that identity the
   **Storage Blob Data Reader** role on the storage account. The sensor signs in with it; no key
   or secret goes in the config.
3. Let the sensor VM reach the storage account's blob endpoint over HTTPS. If the storage account
   has a firewall, allow the sensor's subnet.

| Setting | Default | Description |
| --- | --- | --- |
| `azure_flow_logs.storage_account` | none (required when enabled) | Storage account the flow logs are written to, or a comma-separated list of them, for example `flowlogseast,flowlogswest`. See [Several storage accounts](#several-storage-accounts) |
| `azure_flow_logs.container` | `insights-logs-flowlogflowevent` | Container that holds them, Network Watcher's default. The same container is read in every storage account |
| `azure_flow_logs.blob_endpoint` | `https://<storage_account>.blob.core.windows.net` | Blob endpoint, for a sovereign cloud. Must be `https`, and works with one storage account only |
| `azure_flow_logs.managed_identity_client_id` | empty | Client ID of a user-assigned managed identity. Empty uses the VM's system-assigned identity. The one identity reads every storage account |
| `azure_flow_logs.vnet_cidrs` | empty | Comma-separated IPv4 address spaces of the virtual network, or of every virtual network the storage accounts log, for example `10.0.0.0/16`. They set `local_orig` and `local_resp`, and decide which denied flows come from outside the network. Empty treats private addresses (RFC 1918) as local; set it if the network uses public address space internally |
| `azure_flow_logs.lb_rules` | empty | Comma-separated `<backend address or CIDR>:<port>[/tcp\|/udp]=<service>` entries that set `service` for traffic to a load balancer's backends, for example `10.0.2.0/24:443=ssl,10.0.2.0/24:80=http`. Flow logs carry no protocol detection, so without a rule `service` is unset |
| `azure_flow_logs.poll_interval_seconds` | `60` | How often new flow log records are read (10 to 3600). Azure adds records about once a minute |
| `azure_flow_logs.max_flow_age_minutes` | `60` | A connection open longer than this is uploaded with its counts so far and continues in a new record (5 to 1440) |
| `azure_flow_logs.state_file` | `logs/flowlogs-state.json` (Docker: `/var/log/enigma-sensor/flowlogs-state.json`) | Records how far each flow log has been read and the connections still open. Keep it on persistent storage: without it the sensor reads the last two hours again |

`capture.output_dir` is required with flow logs on: each poll writes its `conn.log` to a
`zeek_out_flowlog_<time>` folder there, kept for `capture.retention_hours` like a capture's.
`zeek.excluded_subnets` applies to these records too.

Azure logs a connection as it begins, every five minutes while it is open, and when it ends. The
sensor adds up those intervals and uploads one record per connection when it ends, as Zeek does,
so it uploads a connection that is still open only once it reaches `max_flow_age_minutes`. When
two flow-logged VMs talk to each other, both network interfaces log the connection; it is uploaded
once, from the side that started it. This matching goes by private address, so addresses must be
unique across all the flow logs one sensor reads: give virtual networks with overlapping address
spaces a sensor each, or their flows between same-addressed VMs are dropped as duplicates.

Delivery is at least once. The state file is saved only after a poll's records are uploaded or
buffered, so a restart or a failed upload reads again from the same place rather than losing
records; if the sensor stops between an upload and saving the state file, the next start uploads
that poll's records again. On a first start the sensor reads every flow log file changed in the
last two hours, from its beginning. After it has been stopped, or unable to read the storage
account, it reads back to where it left off, up to 24 hours; older files are skipped and the log
says how many. A failure that repeats every poll, such as a missing role assignment, is logged
once with what to check, then hourly until it clears; it never causes flow logs to be skipped.
The only files skipped on purpose are logged: one that holds a record that cannot be read
(from that record on), one that was deleted from the storage account, and one that keeps
failing to download for two hours with an error about that file alone.

#### Several storage accounts

Azure writes a virtual network's flow logs to a storage account in the same region, so virtual
networks in several regions mean several storage accounts. One sensor can read them all: list
them in `azure_flow_logs.storage_account`, and in Azure give the sensor VM's managed identity the
**Storage Blob Data Reader** role on each one. Role assignments are not tied to a region, so no key
or secret is needed for any account. If an account in another region has a firewall, it must let
the sensor in; a private endpoint for that account in the sensor's virtual network is the
dependable way, since a virtual network rule may not cover a network in another region. Reading an
account in another region is billed as data transfer between regions.

The accounts are read as one: a connection between VMs whose flow logs are in different accounts,
over peered virtual networks, is uploaded once, and each poll's download limit is shared, so
reading more accounts does not use more memory. When one account cannot be read (a missing role
assignment, a firewall, a deleted container), the others are still read and uploaded, the log
names the account with what to check, and once it can be read again its flow logs are read back
to where it left off, up to 24 hours, as after a restart.

Add an account at the end of the list. The sensor keeps its place in the first account under that
account's file names alone, so the first account must stay first: put another account first and
the sensor reads the last two hours of both again, uploading those records twice. Removing the
first account does the same to the account that becomes first; removing any other account
does not.

#### Flow logs next to a virtual network TAP

The sensor removes duplicates only between flow-logged network interfaces. A connection between a
VM covered by the TAP and a flow-logged VM is seen twice: Zeek captures it from the TAP, and the
flow-logged interface logs it. Both are uploaded, with different `uid`s, so the connection is
counted twice. `zeek.excluded_subnets` cannot drop only one copy, since it applies to both.

To keep this overlap small, flow log only the VMs the TAP cannot cover, by network interface.
Flow logging a whole subnet or virtual network that the TAP also covers would duplicate most of
the traffic.

#### How flow log records differ from a capture's

Flow logs record less than a capture, so these records are coarser:

- only `conn` records: there are no `dns`, `dhcp`, `ja3_ja4` or `ja4s` logs for these VMs;
- `orig_bytes` and `resp_bytes` are estimates, because Azure counts IP bytes, headers included;
- `conn_state` is only `SF` (ended, with a reply), `S1` (still open or its end was not logged,
  with a reply) or `S0` (no reply, or denied), and `history` only marks a logged begin (`S`) and
  end (`F`). Azure does not say whether a connection was reset or closed normally;
- a flow Azure denied from outside the network (see `vnet_cidrs`) is dropped and counted in the
  log: it was blocked before it reached the VM, so a capture would never see it, and on an
  internet-facing VM it is mostly scanning. A denied flow from inside the network is uploaded as
  `S0`, as a capture of the sender would record its unanswered attempt. Nothing in a record
  marks it as denied;
- `service` comes only from `lb_rules`;
- `missed_bytes` and `tunnel_parents` are not set: Azure does not measure them;
- IPv6 flows and load balancer health probes from `168.63.129.16` are dropped.

---

## What gets uploaded

Zeek writes its logs as JSON, and the sensor maps each record into a fixed set of typed fields
before upload. A field a newer Zeek version adds is not uploaded until it is added to that set, so
upgrading Zeek cannot break ingest. Each upload carries the records (compressed), their count per
log, and a small set of sensor metadata: the network ID, a machine ID, sensor and Zeek versions,
operating system and architecture, up to ten private IPv4 addresses of the sensor host, and a
session ID. A capture window with no records uploads nothing.

Each upload attempt times out after 4.5 minutes. If an upload fails three times (waiting 2.5 to 5
seconds, then 5 to 10 seconds, between attempts), or is interrupted because the sensor is stopping,
it is saved to `buffering.dir` and retried before the next upload, until it is older than
`buffering.max_age_hours`.

The buffer is capped by size too, so a long outage cannot fill the disk. Before saving, the sensor
deletes the oldest buffered uploads (including `.bin` files from older sensor versions) until the
new one fits under `buffering.max_size_mb` and leaves `buffering.min_free_mb` free, and logs how
many it deleted (`Buffer full: dropped the N oldest buffered payload(s)`). If the disk would stay
below `buffering.min_free_mb` even with the whole buffer deleted, nothing is deleted and the new
upload is not saved.

If the API refuses an upload as invalid (status 400), it is not retried or buffered: sending it
again cannot succeed. The sensor logs the refusal and carries on with the next window.

If the API rejects the API key with `410 Gone` (for example, a revoked key), the upload is not
retried or buffered, and the sensor stops capturing and exits with code 0. The Linux service
(systemd `Restart=on-failure`) and the Windows service (NSSM set to exit on code 0) stay stopped.
Docker's `--restart=unless-stopped` starts the container again, so it captures one more window,
gets another 410 and exits again. Check the log for `410 Gone` if a sensor's data stops arriving,
and start the service again after fixing the key.

---

## Diagnostics

```sh
enigma-sensor --version
enigma-sensor collect-logs
```

`collect-logs` writes `enigma-logs-YYYYMMDD-HHMMSS.tar.gz` (Linux and macOS) or `.zip` (Windows) in
the current directory. Run it as root (`sudo`) or from an administrator prompt, and send the archive
to Enigma AI support. It contains:

- `config.json`, the sensor's effective config: the file it loads, found in the same order the
  sensor uses (see [Configuration](#configuration)), with any `SENSOR_*` environment overrides
  applied, as Docker sensors use. With no file but env-supplied settings, it is built from those
  alone. Secrets are masked, including a key that exists only in the environment. Every text value
  under `enigma_api` except `server` and `ca_cert_file` is masked with `*`, whatever the key is
  called. A config that is not valid JSON is left out, because its key cannot be located;
  `collect-logs.txt` says so;
- the sensor log named by `logging.file` and its rotated backups (decompressed);
- on Windows, the service log in `C:\ProgramData\EnigmaSensor\logs`;
- everything under `capture.output_dir`;
- the sensor version, system information, and `collect-logs.txt`, which lists the paths it used and
  any error loading the config.

The API key is masked with `*` in the logs too, including keys that earlier sensor versions wrote to
the log. Relative paths in the config resolve against the current directory, then the directory
holding the sensor binary, which is the Windows service's working directory. On Linux, if the config
is missing or does not parse, it falls back to `/var/log/enigma-sensor` and
`/var/lib/enigma-sensor/captures`. If nothing is found, it fails and lists the paths it tried.

On Linux and macOS the archive is readable only by the user who ran it; on Windows it takes the
permissions of the folder it is written to. `collect-logs` refuses to overwrite an existing file.

### Remote diagnostics request

`diagnostics.allow_remote_request` is off by default. When it is on, Enigma AI can ask for a
diagnostics bundle through the heartbeat. The sensor then builds the same bundle as `collect-logs`,
minus captures and Zeek output (nothing under `capture.output_dir`), always as a `.zip`, and uploads
it once per request, retrying a failed upload up to 3 times (after 30, 60 and 120 seconds). The
bundle is deleted afterwards, whether or not it was sent. A bundle over 100 MB is not sent. Every
failure counts as a diagnostics error in the heartbeat. When the setting is off, the sensor logs
the request once and sends nothing.

---

## License

The Enigma AI Sensor is licensed under the [PolyForm Internal Use License 1.0.0](LICENSE): you may
install and run it for your organization's internal operations, but not redistribute it. Third-party
components are licensed separately; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

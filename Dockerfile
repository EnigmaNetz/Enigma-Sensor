# Stage 1: builder
# golang:1.27-bookworm provides Go 1.27 on Debian Bookworm (amd64)
# libpcap-dev and CGO are not needed by the Linux build: it uses only the pure-Go
# gopacket/pcapgo; gopacket/pcap is Windows-only.
FROM golang:1.27-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Copy dependency files first to leverage layer caching.
# Module downloads are re-used when only application code changes.
COPY go.mod go.sum ./
RUN go mod download

# Copy full source and compile a statically linked binary for linux/amd64.
# CGO_ENABLED=1 is kept as before; see the note on libpcap-dev above.
COPY . .
RUN CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
    go build -o enigma-sensor ./cmd/enigma-sensor


# Stage 2: the bundled Zeek runtime
# The same Zeek 8.0.10 the Linux .deb ships: unpacked from the vendored, checksummed
# zeek-lts-core package at installer/linux/zeek/ubuntu-22.04/ into the layout the
# sensor resolves relative to its binary (/usr/local/bin/../lib/enigma-sensor/zeek).
# Nothing is installed, so the image has no /opt/zeek. stage-bundle.sh runs the
# staged binary to check its version, so this stage needs Zeek's shared libraries.
FROM ubuntu:24.04 AS zeek-bundle

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpcap0.8t64 \
        libssl3t64 \
        libmaxminddb0 \
        libzmq5 \
        libkrb5-3 \
    && rm -rf /var/lib/apt/lists/*

COPY installer/linux/zeek/ /tmp/zeek/
RUN bash /tmp/zeek/stage-bundle.sh /tmp/zeek/ubuntu-22.04 /usr/local/lib/enigma-sensor/zeek


# Stage 3: runtime
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Install runtime dependencies.
# tcpdump: packet capture on Linux
# ca-certificates: TLS root CAs for gRPC connections to the Enigma API
# libpcap0.8t64: shared library required by the CGO-linked enigma-sensor binary and Zeek
# libssl3t64, libmaxminddb0, libzmq5, libkrb5-3: shared libraries the bundled Zeek links
#   against (libc6, libstdc++6, libgcc-s1 and zlib1g are in the base image)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        tcpdump \
        ca-certificates \
        libpcap0.8t64 \
        libssl3t64 \
        libmaxminddb0 \
        libzmq5 \
        libkrb5-3 \
    && rm -rf /var/lib/apt/lists/*

# The bundled Zeek, checked again here so a missing runtime library fails the build.
COPY --from=zeek-bundle /usr/local/lib/enigma-sensor/zeek /usr/local/lib/enigma-sensor/zeek
RUN /usr/local/lib/enigma-sensor/zeek/bin/zeek --version | grep -q ' version 8\.0\.10$'

# Create runtime directories used by the sensor.
# /etc/enigma-sensor     config files (config.json mounted here at runtime)
# /var/log/enigma-sensor log output
# /var/lib/enigma-sensor/captures PCAP working directory
RUN mkdir -p \
        /etc/enigma-sensor \
        /var/log/enigma-sensor \
        /var/lib/enigma-sensor/captures

# Copy compiled binary from the builder stage. The Zeek scripts (sampling, DHCP,
# JA3/JA4) are embedded in the binary via the zeekscripts package and written to
# the run directory at processing time, so no separate zeek-scripts/ copy is needed.
COPY --from=builder /src/enigma-sensor /usr/local/bin/enigma-sensor

# The sensor's license, and third-party notices for the binary and the bundled Zeek.
COPY LICENSE THIRD_PARTY_NOTICES /usr/share/doc/enigma-sensor/

# Copy the example config as a template; operators mount or override config.json
# at /etc/enigma-sensor/config.json to supply API keys and settings.
COPY config.example.json /etc/enigma-sensor/config.template.json

# Copy and enable the container entrypoint.
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

WORKDIR /app

# Packet capture requires CAP_NET_RAW and CAP_NET_ADMIN.
# Running as root is the simplest way to satisfy this; operators should grant
# only the required capabilities (--cap-add NET_RAW --cap-add NET_ADMIN)
# and consider using a non-root user with file capabilities in hardened envs.
USER root

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["/usr/local/bin/enigma-sensor"]

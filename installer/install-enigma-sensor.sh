#!/bin/bash
set -eu

# Resolve the directory holding this script so the sensor package is found
# regardless of the caller's working directory.
SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd)

# --- User-provided variables ---
ENIGMA_API_KEY="${ENIGMA_API_KEY:-}"
ENIGMA_API_URL="${ENIGMA_API_URL:-api.enigmaai.net:443}"
ENIGMA_NETWORK_ID="${ENIGMA_NETWORK_ID:-}"

# --- Validation function for network ID ---
validate_network_id() {
  local network_id="$1"
  local len=${#network_id}

  # Check length (1-64)
  if [ "$len" -lt 1 ] || [ "$len" -gt 64 ]; then
    return 1
  fi

  # Check format: alphanumeric start/end, allows letters, numbers, spaces, hyphens, underscores
  # Must start with alphanumeric
  if ! echo "$network_id" | grep -q '^[a-zA-Z0-9]'; then
    return 1
  fi

  # Must end with alphanumeric
  if ! echo "$network_id" | grep -q '[a-zA-Z0-9]$'; then
    return 1
  fi

  # Must contain only allowed characters (letters, numbers, spaces, hyphens, underscores)
  if echo "$network_id" | grep -q '[^a-zA-Z0-9 _-]'; then
    return 1
  fi

  return 0
}

# Escapes a value for a JSON string literal in the config written below: the API
# key and server address are not restricted to safe characters.
json_escape() {
  local value="$1"
  value=${value//\\/\\\\}
  value=${value//\"/\\\"}
  printf '%s' "$value"
}

# --- Prompt for API Key if not set ---
if [ -z "$ENIGMA_API_KEY" ]; then
  echo "ENIGMA_API_KEY environment variable not set."
  read -r -s -p "Enter your Enigma API Key: " ENIGMA_API_KEY
  echo
  if [ -z "$ENIGMA_API_KEY" ]; then
    echo "ERROR: API key is required."
    exit 1
  fi
fi
# A real key never contains control characters; refuse one rather than write it.
case "$ENIGMA_API_KEY" in
  *[[:cntrl:]]*)
    echo "ERROR: the API key contains control characters. Check that it was pasted correctly."
    exit 1
    ;;
esac

# --- Prompt for Network ID if not set ---
if [ -z "$ENIGMA_NETWORK_ID" ]; then
  echo "ENIGMA_NETWORK_ID environment variable not set."
  echo "Network ID requirements:"
  echo "  - 1 to 64 characters"
  echo "  - Letters, numbers, spaces, hyphens, and underscores only"
  echo "  - Must start and end with a letter or number"
  echo "  - Example: HQ-Firewall-01"
  read -r -p "Enter your Network ID: " ENIGMA_NETWORK_ID
  if [ -z "$ENIGMA_NETWORK_ID" ]; then
    echo "ERROR: Network ID is required."
    exit 1
  fi
fi

# --- Validate Network ID ---
if ! validate_network_id "$ENIGMA_NETWORK_ID"; then
  echo "ERROR: Invalid Network ID '$ENIGMA_NETWORK_ID'."
  echo "Requirements:"
  echo "  - 1 to 64 characters"
  echo "  - Letters, numbers, spaces, hyphens, and underscores only"
  echo "  - Must start and end with a letter or number"
  exit 1
fi

# --- Detect OS ---
if [ -f /etc/os-release ]; then
  . /etc/os-release
  OS_ID=$ID
  VERSION_ID=$VERSION_ID
else
  echo "ERROR: Cannot detect OS type (missing /etc/os-release)."
  exit 1
fi

case "$OS_ID" in
  ubuntu|debian)
    # --- Refuse Ubuntu releases the bundled Zeek cannot run on ---
    # Ubuntu 20.04 and older are end of life and ship glibc 2.31 with libssl1.1,
    # below the libc6 >= 2.34 and libssl3 that the sensor's bundled Zeek 8.0
    # needs, so stop before spending an apt run on a host that cannot work.
    # Debian is unaffected.
    if [ "$OS_ID" = "ubuntu" ]; then
      UBUNTU_MAJOR=${VERSION_ID%%.*}
      case "$UBUNTU_MAJOR" in
        ''|*[!0-9]*) ;;
        *)
          if [ "$UBUNTU_MAJOR" -le 20 ]; then
            echo "ERROR: Ubuntu $VERSION_ID is not supported by the Enigma Sensor installer."
            echo "  Ubuntu 20.04 and older are end of life and ship glibc 2.31 with libssl1.1."
            echo "  The sensor's bundled Zeek 8.0 needs libc6 >= 2.34 and libssl3, so it cannot run here."
            echo "  Use Ubuntu 22.04 or later, or run the sensor in Docker:"
            echo "    docker run ... ghcr.io/enigmanetz/enigma-sensor:latest"
            exit 1
          fi
          ;;
      esac
    fi

    export DEBIAN_FRONTEND=noninteractive

    # --- Find the Enigma Sensor .deb package ---
    sensor_debs=("$SCRIPT_DIR"/*.deb)
    if [ ! -e "${sensor_debs[0]}" ]; then
      sensor_debs=(./*.deb)
    fi
    PKG="${sensor_debs[0]}"
    if [ ! -e "$PKG" ]; then
      echo "ERROR: No .deb package found in $SCRIPT_DIR or the current directory."
      exit 1
    fi

    # --- Install the Enigma Sensor package ---
    # The package carries its own Zeek 8.0.10 at /usr/local/lib/enigma-sensor/zeek
    # and depends only on shared libraries and tcpdump. apt, not dpkg, so those
    # resolve from the distribution's own repositories; --no-install-recommends
    # matches the Dockerfile. A system Zeek is never installed, removed or
    # changed: /opt/zeek, its packages, apt holds and apt sources stay as they are.
    # Not fatal: a broken source left by an earlier installer (for example the old
    # OpenSUSE Zeek repository) makes the update fail without affecting the
    # distribution's own lists. A library that is really missing fails the install below.
    if ! apt-get update; then
      echo "WARNING: apt-get update failed (see above); continuing with the existing package lists."
    fi
    if ! apt-get install -y --no-install-recommends "$PKG"; then
      echo "ERROR: apt could not install $PKG."
      echo "       See the apt errors above: an unmet libc6 or libssl3 dependency means"
      echo "       $OS_ID $VERSION_ID is too old for the sensor's bundled Zeek."
      exit 1
    fi
    if [ "$(dpkg-query -W -f='${Status}' enigma-sensor 2>/dev/null || true)" != "install ok installed" ]; then
      echo "ERROR: the Enigma Sensor package could not be installed."
      exit 1
    fi

    # --- Check the bundled Zeek runs ---
    # --version reads no scripts or plugins, so a system Zeek or ZEEK* variables
    # in this shell cannot affect it.
    BUNDLED_ZEEK=/usr/local/lib/enigma-sensor/zeek/bin/zeek
    BUNDLED_ZEEK_VERSION=8.0.10
    zeek_version_out=$("$BUNDLED_ZEEK" --version 2>&1 || true)
    case "$zeek_version_out" in
      *" version $BUNDLED_ZEEK_VERSION") ;;
      *)
        echo "ERROR: the sensor's bundled Zeek at $BUNDLED_ZEEK does not run as Zeek $BUNDLED_ZEEK_VERSION."
        echo "       It reported: ${zeek_version_out:-<nothing>}"
        echo "       Reinstall the package with: apt-get install --reinstall $PKG"
        # The package's postinst has already started and enabled the service;
        # without a working Zeek it would delete every capture, so stop it and
        # keep it from starting at boot. Reinstalling enables it again.
        systemctl disable --now enigma-sensor 2>/dev/null || true
        exit 1
        ;;
    esac

    # Report what an older installer left behind, so the operator can decide
    # whether to remove it. Nothing here changes it.
    if [ -e /opt/zeek ]; then
      echo "Note: the Zeek at /opt/zeek was left in place, no longer used by the sensor."
      leftover_zeek=$(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'zeek*' 2>/dev/null \
        | awk '$1 ~ /^.i/ { printf "%s ", $2 }' || true)
      if [ -n "$leftover_zeek" ]; then
        echo "      Installed Zeek packages: ${leftover_zeek% }"
        echo "      If nothing else on this host uses them, remove them with: apt-get remove ${leftover_zeek% }"
      fi
    fi
    for zeek_source in /etc/apt/sources.list.d/security:zeek.list /etc/apt/sources.list.d/security:zeek.sources; do
      if [ -e "$zeek_source" ]; then
        echo "Note: the OpenSUSE Zeek apt source $zeek_source is still configured."
        echo "      It can upgrade a system Zeek to a new major version. The sensor no longer"
        echo "      uses it; remove it if nothing else on this host needs it."
      fi
    done
    ;;
  *)
    echo "ERROR: Unsupported Linux distribution: $OS_ID"
    echo "  The installer supports Ubuntu and Debian. On other distributions, run the sensor in Docker:"
    echo "    docker run ... ghcr.io/enigmanetz/enigma-sensor:latest"
    exit 1
    ;;
esac

# --- Write config file only if it doesn't exist ---
# The config holds the API key, so only root may read it. The umask applies
# while the file is created, so it is never readable by others, even briefly.
mkdir -p /etc/enigma-sensor
if [ ! -f /etc/enigma-sensor/config.json ]; then
  CONFIG_NETWORK_ID=$(json_escape "$ENIGMA_NETWORK_ID")
  CONFIG_API_KEY=$(json_escape "$ENIGMA_API_KEY")
  CONFIG_API_URL=$(json_escape "$ENIGMA_API_URL")
  (umask 077 && cat > /etc/enigma-sensor/config.json <<EOF
{
  "network_id": "$CONFIG_NETWORK_ID",
  "logging": {
    "file": "/var/log/enigma-sensor/enigma-sensor.log",
    "max_size_mb": 100,
    "log_retention_days": 7
  },
  "capture": {
    "output_dir": "/var/lib/enigma-sensor/captures",
    "window_seconds": 60,
    "loop": true,
    "interface": "any",
    "retention_hours": 24
  },
  "enigma_api": {
    "api_key": "$CONFIG_API_KEY",
    "server": "$CONFIG_API_URL",
    "upload": true,
    "max_payload_size_mb": 25
  },
  "zeek": {
    "sampling_percentage": 100
  }
}
EOF
  )
fi
# Also tighten a config left world-readable by an earlier installer version.
chmod 600 /etc/enigma-sensor/config.json

# --- Create necessary directories ---
mkdir -p /var/log/enigma-sensor
mkdir -p /var/lib/enigma-sensor/captures
chown -R root:root /var/log/enigma-sensor /var/lib/enigma-sensor
chmod 755 /var/log/enigma-sensor /var/lib/enigma-sensor
chmod 644 /var/lib/enigma-sensor/captures

# --- Restart the service and check it stays up, if systemd is running ---
# A fresh package install can leave the unit at its start limit, so clear that first.
# Type=simple reports active as soon as the process starts, so poll for a few seconds
# to catch a sensor that exits straight away.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl reset-failed enigma-sensor || true
  service_ok=1
  if systemctl restart enigma-sensor; then
    for _ in 1 2 3 4 5; do
      sleep 1
      state=$(systemctl is-active enigma-sensor 2>/dev/null || true)
      if [ "$state" != "active" ]; then
        service_ok=0
        break
      fi
    done
  else
    service_ok=0
    state=$(systemctl is-active enigma-sensor 2>/dev/null || true)
  fi
  if [ "$service_ok" != "1" ]; then
    echo "ERROR: the enigma-sensor service is not running (state: ${state:-unknown})."
    echo "Last service log lines:"
    journalctl -u enigma-sensor -n 20 --no-pager || true
    echo "Check 'sudo systemctl status enigma-sensor' and the config at /etc/enigma-sensor/config.json."
    exit 1
  fi
fi

echo "Enigma Sensor installed and configured."

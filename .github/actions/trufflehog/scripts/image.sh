#!/usr/bin/env bash
# Print the TruffleHog image pinned in the Dockerfile given as $1. Fails unless the file has
# exactly one FROM line and it names the official image by release tag and digest.
set -euo pipefail

froms=$(grep -iE '^[[:space:]]*FROM[[:space:]]' "$1" || true)
if ! [[ "$froms" =~ ^FROM\ (ghcr\.io/trufflesecurity/trufflehog:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64})$ ]]; then
  echo "::error::$1 must have one line 'FROM ghcr.io/trufflesecurity/trufflehog:<version>@sha256:<digest>'." >&2
  exit 1
fi
echo "${BASH_REMATCH[1]}"

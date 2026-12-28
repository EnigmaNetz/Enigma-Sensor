#!/usr/bin/env bash
# Scan the commits after $BASE, up to $HEAD (empty: the checked-out commit), of the git repo in
# the current directory. Exits non-zero on a finding or when the range cannot be scanned.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
image=$(bash "$here/image.sh" "$here/../Dockerfile")

# A range that resolves to nothing would scan nothing and pass, so refuse it.
base=$(git rev-parse --verify --quiet --end-of-options "${BASE:-}^{commit}") || {
  echo "::error::TruffleHog base commit '${BASE:-}' is not in this checkout (is fetch-depth 0 set?)."
  exit 1
}
head=$(git rev-parse --verify --quiet --end-of-options "${HEAD:-HEAD}^{commit}") || {
  echo "::error::TruffleHog head commit '${HEAD:-}' is not in this checkout (is fetch-depth 0 set?)."
  exit 1
}
if [ "$base" = "$head" ]; then
  echo "::error::TruffleHog base and head are the same commit ($base), so there is nothing to scan."
  exit 1
fi

# The image's entrypoint evaluates its last argument in a shell, so that stays a constant.
args=(--exclude-paths=secret-scanning/exclude-paths.txt --no-verification --exclude-detectors=Enigma)

echo "Scanning $base..$head with $image"
docker run --rm -v "$PWD:/tmp" -w /tmp "$image" \
  git file:///tmp/ --since-commit "$base" --branch "${HEAD:+$head}" \
  --fail --no-update --github-actions "${args[@]}"

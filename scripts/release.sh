#!/usr/bin/env bash
# Create a new ssconv release.
#
# Usage:
#   VERSION=0.2.0 bash scripts/release.sh
#
# This script:
#   1. Updates the version in Cargo.toml (workspace root + crates)
#   2. Runs cargo check to update Cargo.lock
#   3. Commits the version bump
#   4. Tags the commit as v$VERSION
#   5. Pushes the commit and tag to origin
#
# The tag push triggers .github/workflows/release.yml which builds
# release artifacts and publishes them to GitHub Releases.

set -euo pipefail

if [[ -z "${VERSION:-}" ]]; then
    echo "error: VERSION is not set." >&2
    echo "usage: VERSION=0.2.0 bash scripts/release.sh" >&2
    exit 1
fi

# Strip leading 'v' if provided
VERSION="${VERSION#v}"
TAG="v${VERSION}"

echo "Releasing ssconv ${TAG}"

# Check for clean working tree
if [[ -n "$(git status --porcelain)" ]]; then
    echo "error: working tree is not clean. Commit or stash changes first." >&2
    exit 1
fi

# Update version in all Cargo.toml files
sed -i.bak '1,/^version = ".*"$/s/^version = ".*"$/version = "'"${VERSION}"'"/' Cargo.toml
sed -i.bak '1,/^version = ".*"$/s/^version = ".*"$/version = "'"${VERSION}"'"/' crates/ssconv-core/Cargo.toml
sed -i.bak '1,/^version = ".*"$/s/^version = ".*"$/version = "'"${VERSION}"'"/' crates/ssconv-wasm/Cargo.toml
rm -f Cargo.toml.bak crates/ssconv-core/Cargo.toml.bak crates/ssconv-wasm/Cargo.toml.bak

if [[ -z "$(git diff -- Cargo.toml crates/ssconv-core/Cargo.toml crates/ssconv-wasm/Cargo.toml)" ]]; then
    echo "error: version bump produced no manifest changes." >&2
    exit 1
fi

# Update Cargo.lock
cargo check --quiet 2>/dev/null

# Commit and tag
git add Cargo.toml Cargo.lock crates/ssconv-core/Cargo.toml crates/ssconv-wasm/Cargo.toml
git commit -m "release ${TAG}"
git tag "${TAG}"

echo "Pushing to origin..."
git push origin main --tags

echo ""
echo "Done. Release workflow will build and publish artifacts for ${TAG}."
echo "Track progress at: https://github.com/waterlens/ssconv/actions"

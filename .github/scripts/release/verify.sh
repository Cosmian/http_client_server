#!/usr/bin/env bash
# Checks the prepared release: versions, Cargo.lock, changelog entry and crates.io.
# The tests, the WASM build and the publication dry run run in ci.yml on release/X.Y.Z.
set -euo pipefail

python3 .github/scripts/release/version.py verify
cargo metadata --locked --format-version 1 >/dev/null

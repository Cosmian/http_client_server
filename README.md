# HTTP Client & Server Utilities

This repository contains a collection of Rust crates designed to facilitate the development of HTTP clients and servers
with a focus on security, configuration management, and logging.

## Crates

### `cosmian_http_client`

A comprehensive HTTP client library with robust authentication support:

- Multiple authentication mechanisms including OAuth2
- Custom certificate verification for enhanced security
- Support for client certificates (TLS client authentication)
- Integration with Actix for session management (optional feature)
- Configurable request handling with support for different content types

### `cosmian_logger`

A flexible logging utility that simplifies tracing and telemetry:

- OpenTelemetry integration for distributed tracing
- Support for stdout, file, and syslog outputs
- Configurable log levels and formats
- Tokio runtime integration
- Metrics collection capabilities

### `cosmian_config_utils`

Utilities for managing application configuration:

- Loading configuration from various sources (files, environment variables)
- Parsing of TOML and JSON configuration formats
- URL parsing and validation
- Base64 encoding/decoding for configuration values

## Getting Started

To use these crates in your project, add them to your `Cargo.toml`:

```toml
[dependencies]
cosmian_http_client = { version = "X.Y.Z", features = ["session"] }
cosmian_logger = "X.Y.Z"
cosmian_config_utils = "X.Y.Z"
```

## Release

Releases use the **Release (Git-flow)** workflow (`.github/workflows/release.yml`), started
manually from the Actions tab with `old-version` (the current workspace version) and `version`
(`X.Y.Z`):

1. It creates `release/X.Y.Z` from `develop`, moves the workspace version in `Cargo.toml` and
   `Cargo.lock`, and writes the `CHANGELOG.md` entry with git-cliff (`cliff.toml`, conventional
   commits since the last tag). It refuses a version that is not greater than the current one or
   already on crates.io.
2. `ci.yml` must pass on the release branch (tests, WASM build, lints, publication dry run).
3. It merges the release into `main`, tags it `X.Y.Z`, merges it back into `develop` and deletes
   the branch. The tag runs `ci.yml`, which publishes the three crates on crates.io and creates the
   GitHub release.

If the validation fails, push a fix to `release/X.Y.Z` and rerun the workflow with the same inputs:
the release is resumed and the steps already done are skipped. Set `old-version` equal to
`version` when `develop` already carries the release version and its changelog entry.

The workflow uses the `PAT_TOKEN` organization secret, whose owner must be allowed to push to the
protected `main` and `develop` branches; the publication uses the `CRATES_IO` secret. The release
scripts (`.github/scripts/release/`) are tested by
`python3 -m unittest discover -s tests -p release_test.py`.

## License

This project is licensed under the Business Source License 1.1 (BUSL-1.1).

## Repository

<https://github.com/Cosmian/http_client_server>

## Authors

- Bruno Grieder <bruno.grieder@cosmian.com>
- Emmanuel Coste <emmanuel.coste@cosmian.com>

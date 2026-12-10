# Changelog

All notable changes to this project will be documented in this file.

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) style sections and semantic versioning.

## [Unreleased]

## [0.0.17] - 2026-12-10

### Changed

- `cage identity basic create` generates a post-quantum hybrid identity. age 1.4.0 deprecates
  generating X25519 identities because they are not post-quantum.
- Update filippo.io/age to 1.4.0. Encrypting to `age1tagpq1` recipients writes the new
  `mlkem768p256tagv2` stanza, which needs age-plugin-yubikey 0.6.0 or age-plugin-se 0.3.0 to
  decrypt. Encrypting to an existing X25519 identity still works: cage takes
  the recipient from the identity in the same file instead of parsing its public key comment.

### Removed

- X25519 basic identity creation, and the `--pq` flag of `cage identity basic create`, whose
  post-quantum identity is now the only kind.
- Native encryption to legacy P-256 `age1tag1` recipients, which age 1.4.0 deprecates. They now
  encrypt only through an `age-plugin-tag` plugin on `PATH`. Create Secure Enclave and YubiKey
  identities with post-quantum `age1tagpq1` recipients instead.

## [0.0.16] - 2026-12-10

### Security

- Built with Go 1.27.5, which fixes CVE-2026-97044, CVE-2026-97047, CVE-2026-97048,
  CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053 in `net/http`, `net/http/httputil`,
  `mime/multipart`, and `encoding/json`. `cage` imports `net/http`, `mime/multipart`, and
  `encoding/json`.

## [0.0.15] - 2026-11-30

### Fixed

- Release binaries declare macOS 13 Ventura as their minimum version. The CGO build used to take the
  build machine's version, so the 0.0.12 and 0.0.13 binaries declared macOS 15 Sequoia.

## [0.0.13] - 2026-11-30

### Security

- Built with Go 1.27.4, which fixes CVE-2026-97033 to CVE-2026-97043 and CVE-2026-97054 in the Go
  toolchain and standard library. govulncheck reports GO-2026-6859 (CVE-2026-97054), an HTTP/1
  server crash in `net/http`, as reachable. `cage` runs no HTTP server, so it was not exposed.
- Updated `golang.org/x/crypto` to 0.59.0, which resolves GO-2026-5932 in its unmaintained
  `openpgp` package. `cage` never imported that package.

## [0.0.12] - 2026-10-21

### Added

- Added a local signed release command that authorizes an exact GitHub-built Go release manifest.

### Changed

- Built release binaries with Go 1.27.3, which requires macOS 13 Ventura or later.

### Security

- Split third-party validation, GitHub-owned CGO artifact construction, local authorization, and credentialed GitHub publication into separate trust domains.
- Bound each release to a signed source commit, immutable preparation run and artifact IDs, an exact file manifest, pinned tools, checksums, and GitHub attestations.
- Updated `golang.org/x/crypto` to a release containing the latest security fixes.
- Built with Go 1.27.3 to fix Go standard library vulnerabilities GO-2026-6603, GO-2026-6607,
  GO-2026-6611, GO-2026-6613, GO-2026-6617, and GO-2026-6809, which govulncheck reports as
  reachable. GO-2026-6809 (CVE-2026-111943) makes certificate verification reject chains through
  the compromised eMudhra intermediate CA certificates.

## [0.0.10] - 2026-08-01

### Changed

- Updated the 1Password SDK to its stable 0.4.1 release and refreshed SQLite, TOML, and Go system dependencies.

## [0.0.9] - 2026-06-22

### Added

- Added installation instructions for Homebrew, mise, manual tarball downloads, and `go install`.
- Added Homebrew tap support for installing Apple Silicon macOS release builds.

## [0.0.8] - 2026-06-19

### Added

- Added `cage identity list`, `cage provider list`, and `cage environment inspect NAME` so you can review configured items without exposing secret values.

### Changed

- Management commands now use consistent non-secret `key=value` output and per-row status information.

## [0.0.7] - 2026-06-18

### Added

- Added `cage doctor`, a read-only diagnostic command that checks config, local files, identities, providers, and encrypted cache state without decrypting secrets or contacting 1Password.

## [0.0.6] - 2026-06-17

### Added

- Added `cage cache launchd install` and `cage cache launchd uninstall` so macOS can prune expired encrypted cache files periodically in the background.

## [0.0.5] - 2026-06-17

### Added

- Added `cage cache list`, `cage cache status`, `cage cache prune`, and `cage cache clear` for viewing and managing encrypted Environment caches without printing secret values.
- Added JSON output for cache list and status commands.
- Added `cage environment cache set --overwrite` and `cage environment cache unset` to enable, change, or remove cache settings for an environment.

## [0.0.4] - 2026-06-16

### Added

- Added optional age-encrypted caching for 1Password Environments with per-environment TTL and cache identity settings.
- Added `--skip-cache` and `--refresh-cache` to `cage get` and `cage exec`.

### Changed

- Encrypted Environment caches are stored under the user's XDG cache directory, with cache state tracked under the user's XDG state directory.

### Security

- Expired, inactive, unreadable, and replaced encrypted Environment cache files are deleted automatically during cache maintenance.

## [0.0.3] - 2026-06-16

### Changed

- Hardware-backed decrypt flows now provide clearer terminal prompts when user action is needed.
- Config parsing and environment handling now report invalid input more consistently.

### Security

- Decrypted 1Password provider tokens are wiped from Cage-owned memory immediately after creating the 1Password client, reducing exposure in crash dumps or process-memory inspection.
- `cage exec` and age plugin operations strip common credential, injection, and debug environment variables before launching child processes.
- Identity and provider file paths must stay inside the config directory and cannot escape through absolute paths, `..`, or symlinks.
- Config, identity, and provider files must be owned by the current user and must not be readable or writable by group/others.
- Invalid nested TOML keys, non-string scalar fields, and unsafe environment names are rejected.
- Provider tokens can be encrypted using a public recipient without parsing private identity material.
- Secret file writes are synced before rename and avoid unnecessary permission changes after rename.

## [0.0.2] - 2026-06-15

### Added

- GitHub Releases now provide Apple Silicon macOS (`darwin_arm64`) downloads and checksums.

### Changed

- This release is functionally identical to `0.0.1`.

## [0.0.1] - 2026-06-15

### Added

- Initial macOS-only `cage` CLI.
- Global TOML config loading with `CAGE_CONFIG` and `--config` overrides.
- Basic native age identity management with X25519 and post-quantum identity creation.
- YubiKey and Secure Enclave age-plugin identity management.
- Encrypted 1Password service account provider files.
- 1Password Environment and flat profile management commands.
- `cage get` for single-variable, all-variable, and JSON output.
- `cage exec` for running commands with resolved secrets while stripping `OP_SERVICE_ACCOUNT_TOKEN` from the child environment.
- Shell completion and manpage generation commands.
- Terminal prompts for hardware-backed decrypt flows that need user action.
- Apple Silicon macOS (`darwin_arm64`) release archives compatible with mise's `github:` backend.

### Security

- Provider tokens are encrypted to configured age identities and stored with mode `0600`.
- Created identity files are written with mode `0600`.
- 1Password Environments are not cached on disk.

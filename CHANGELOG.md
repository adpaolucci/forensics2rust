# Changelog

All notable changes to `forensics2rust` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and releases follow **GUAP Policy G10** (`YYYY.MM.DD-<h4 >` Git tags; Cargo SemVer `YYYY.M.D+<h4 >`).

## [Unreleased]

### Added & Changed
- **MCP Schema Validation Parity & `guap-kit` Sync**: Updated `forensics2rust-mcp` schemas for `guap-mcp` pre-execution JSON Schema validation (`-32003` policy precedence ahead of `-32602` invalid-params) — allowing dynamic `srum.db` table columns, union `query` (`["string", "object"]`) and `sort` (`["string", "array"]`) schemas, and `capabilities.experimental.guapRollback = true` (which fails closed with `-32003` under permanent `PolicyMode::ReadOnlyOnly` posture) — and synced `.guap-kit-rev` to `fdb764b8`.
- **Crash Test Stabilization (`d6bfd3f`)**: Sequentialized 8 GiB sparse minidump peek tests in `forensics2rust-crash` to avoid concurrent 24 GiB NTFS temporary file spikes during parallel workspace test runs.
- **Automated Security Scanning & Policy G10 Releases**: Added `.github/workflows/codeql.yml` (CodeQL static analysis for Rust and GitHub Actions), enforced `cargo-deny` (`advisories bans licenses sources`), and aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4 >`) tags with protected `release-approval` environments.
- **Standalone MCP Binary & MSRV `1.89`**: Added standalone `forensics2rust-mcp` binary (`4` shipped binaries total) and standardized workspace MSRV to Rust `1.89` (`edition = "2024"`).

## [0.1.0] - 2026-11-23

### Added
- **12-Crate Pure-Rust DFIR Workspace (Edition 2024, MSRV `1.89`)**: `forensics2rust-core`, `forensics2rust-evtx`, `forensics2rust-hive`, `forensics2rust-srum`, `forensics2rust-crash`, `forensics2rust-artifacts`, `forensics2rust-posture`, `forensics2rust-report`, `forensics2rust-mcp`, `forensics2rust-cli`, `forensics2rust-win32`, and `forensics2rust-iced`.
- **`forensics2rust-core` (`#![forbid(unsafe_code)]`)**: `ForensicSource` (`Live`/`OfflinePath`/`OfflineBytes`), `ForensicError` with graceful `guap_table::TableError` mapping and elevation/missing-artifact classification, 45-tool `FORENSIC_TOOL_CATALOG`, pure-Rust Windows DFIR primitive decoders (FILETIME, OLE Automation DATE, SID, mixed-endian GUID, UTF-16LE, IEEE 802.3 CRC-32, hex, ROT13), `QueryHelper` over `guap-table`, and `tracing_subscriber` logging.
- **Governance & Packaging**: Apache-2.0 `LICENSE`, `NOTICE`, `deny.toml`, `rustfmt.toml`, `.cargo/config.toml`, `mcp.json`, `smithery.yaml`, `metadata.json`, and `packaging/` manifests for WinGet and Homebrew.

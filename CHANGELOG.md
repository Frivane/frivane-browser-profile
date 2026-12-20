# Changelog

## 0.2.0 — Unreleased

- **Breaking change.** `Registry::embedded()` now exposes two observations of
  Chrome 157.0.8103.38. Exact and nearest selection, coverage and the CLI
  no longer return the 433 other historical identities. Their measurements
  remain repository-only inputs to the regression suite.
- Added a bounded, family-neutral TOML parser, engine validation, reference
  comparison and stack diagnostics. A declared qualification cannot change
  the embedded registry.
- Added tests for malformed hex, invalid calendar dates, version overflow,
  field mutations and non-release browser candidates.

## 0.1.0

- Extract measured typed profiles and explicit selection/coverage into an independent crate.
- Keep offline verification optional and capture/key-log tooling separately opt-in.
- Add a one-way data adapter for the companion QUIC recipe schema.
- Preserve measured modes, capture gaps and source-hash provenance; sanitize public fixtures.
- Omit reconstructible CRYPTO duplicates while retaining authenticated Initial bytes and every measured field.

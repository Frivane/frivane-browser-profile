# frivane-browser-profile

Historical, measured browser transport profiles with immutable validated data,
exact browser/version/OS/channel identity, explicit capture gaps, and optional
offline field verification. No network runtime or internal product dependency.

```rust
use frivane_browser_profile::{Browser, Channel, Os, Registry};
let profile = Registry::embedded()
    .latest(Browser::Firefox, Os::Macos, Channel::Stable)?;
assert_eq!(profile.data().schema, 2);
# Ok::<(), frivane_browser_profile::ProfileError>(())
```

`Registry::get` and `SelectionPolicy::Exact` refuse an unavailable identity.
`NearestMeasured` requires explicit opt-in and returns the requested/selected
identity, version delta and substitution limitation. It never crosses browser,
OS or channel. Coverage is measured data or `NotCaptured`, never an inferred
profile. Serde is always available; `serde` remains a compatibility flag.

The embedded catalog has 435 exact build/platform identities. Historical process
modes, architecture and command-line context are retained in measurements.
Headless captures remain headless observations; UA strings do not qualify a
headed browser. WKWebView, URLSession and simulator-only observations are not
promoted to Safari browser profiles. Missing surfaces and decoder gaps remain
explicit. Finite observed alternatives do not describe a probability law or
promise future packet layouts. No adjacent-version or cross-platform projection
is accepted as a new measurement.

## Optional verification

`verify` enables bounded TLS/QUIC Initial/H2/H3 field parsers, fingerprint helpers,
typed claim conversion, reports and mutation-tested comparison. `capture` adds
PCAP/PCAPNG import, authenticated key-log application decoding and the CLI:

```text
cargo run --features capture --example verify -- typed reference.json firefox 160.0 macos stable --json
```

A missing reference/profile field is not a match. Complete-match requires every
claim; source-derived, dynamic and not-captured states are distinct. Reference
files contain sanitized wire projections and source hashes, not original PCAPs.
Private source hashes identify custody inputs; they are not public availability
or an independent attestation. Changed sanitized documents have their own hashes.
Where authenticated Initial packets reconstruct the exact CRYPTO stream, public
references omit that redundant decoded copy. Raw datagrams and decoded field
values are preserved; fragmented and dedicated mutation references retain both.
No secret key material is serialized; key-log parsing is separately opt-in and
buffers are zeroized. Callers control input custody and outputs. Offline parsing
is bounded; it does not make untrusted captures authenticated evidence.

## QUIC data adapter

`quic_adapter` exports a recipe in the schema consumed by `frivane-quic` without
depending on that crate. Unsupported or incomplete observations are refused.
Endpoint choices must be supplied explicitly; measurement values are never
filled from a neighboring version. Backend acceptance and wire equivalence are
separate questions: the companion backend cannot implement every browser's TLS,
packet layout, timing, congestion or HTTP/3 behavior. See its own limitations.

This standalone distribution derives from the original AEGIS profile and offline
verification modules. It contains no product release/admission catalog.
Licensed MIT OR Apache-2.0; upstream notices and dependency texts are preserved.

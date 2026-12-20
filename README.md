# frivane-browser-profile

Historical, measured browser transport profiles with immutable validated data,
exact browser/version/OS/channel identity, explicit capture gaps, and optional
offline field verification. No network runtime or internal product dependency.

```rust
use frivane_browser_profile::{Browser, Channel, Os, Registry};
let profile = Registry::embedded()
    .latest(Browser::Chrome, Os::Macos, Channel::Stable)?;
assert_eq!(profile.data().schema, 2);
# Ok::<(), frivane_browser_profile::ProfileError>(())
```

`Registry::get` and `SelectionPolicy::Exact` refuse an unavailable identity.
`NearestMeasured` requires explicit opt-in and returns the requested/selected
identity, version delta and substitution limitation. It never crosses browser,
OS or channel. Coverage is measured data or `NotCaptured`, never an inferred
profile. Serde is always available; `serde` remains a compatibility flag.

## Release scope

**Breaking change in 0.2.0.** The embedded registry and the package contain
only the measured stable Chrome 157.0.8103.38 baseline for macOS (headed) and
Linux (Xvfb). The observations describe those modes and their recorded gaps.
No other version is selected unless the caller constructs a separate registry.
The historical data and references for 435 identities remain in the repository
for regression tests. The other 433 identities are **non-release test data**.
They cannot be selected through the embedded registry. Capturing a headless UA,
WKWebView, URLSession or a simulator does not qualify a headed browser.
Observed alternatives make no prediction about future packets.

## Inspecting schema 2 TOML

`schema2::parse_profile` reads up to 64 KiB of transport configuration.
It rejects unknown fields, invalid versions and dates, unsupported TLS code
points and inconsistent field combinations. The [schema definition](src/schema2/schema/mod.rs)
lists the required fields. Each nested section has its own typed definition. This format is separate from the measured JSON model.
`ParsedProfile::validate_family` applies Chromium, Gecko or WebKit rules.
`stock_violations` reports reference stack limitations independently.
For Edge and Opera, use `matches_reference` with a trusted measurement to
check all fields in addition to the Chromium shape. Only the order of gap
names is ignored. The caller establishes the reference's provenance.

A document's `qualified` flag is an untrusted claim. Parsing or matching
cannot add a registry entry. The repository's Edge, Opera, Firefox and Safari
TOML samples are **non-release validation fixtures**. No matching network
backend, catalog signer or browser runtime is provided.

## Optional verification

`verify` enables bounded TLS/QUIC Initial/H2/H3 field parsers, fingerprint helpers,
typed claim conversion, reports and mutation-tested comparison. `capture` adds
PCAP/PCAPNG import, authenticated key-log application decoding and the CLI:

```text
cargo run --features capture --example verify -- typed reference.json chrome 157.0.8103.38 macos stable --json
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

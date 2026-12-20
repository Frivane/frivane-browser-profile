# Fingerprint implementation

The `verify` feature exposes these offline parsers. `tls.rs` reads TLS records
and extensions. `tls_parse.rs` handles server name views. `ja3.rs` produces
JA3 and JA3S identifiers. MD5 here identifies a fingerprint and provides no
integrity or authentication guarantee.

`family.rs` normalizes bounded ClientHello inputs and computes JA4.
The record helpers and the family parser accept different input formats.
A successful parse does not qualify an observation for the embedded registry.

See the [public guide](../../README.md) for limits and examples.

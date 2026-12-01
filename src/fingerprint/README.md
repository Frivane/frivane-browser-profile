# Fingerprint implementation

`tls.rs`, `tls_parse.rs` and `ja3.rs` own the original TLS record parser,
SNI views and JA3/JA3S helpers. Core reexports those implementations.
`family.rs` owns the bounded product ClientHello normalizer and JA4 computation;
the measurement tool reexports it. `lib.rs` retains the original facade.

Parsing contracts differ between the historical record helpers and the bounded
family parser; preserve those contracts when maintaining the implementations.
The MD5 output is a JA3 identifier, not an integrity or authentication mechanism.
See the [public guide](../README.md) for limits and examples.

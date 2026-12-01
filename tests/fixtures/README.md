# Sanitized measured references

- `chrome157-tcp.json`: first no-SNI ClientHello from the existing public Chrome
  157.0.8103.38 Linux listener fixture, 2026-11-08. Raw record preserved exactly.
- `chrome157-quic.json`: Chrome for Testing 157.0.8103.38 on macOS, 2026-11-16,
  UDP listener survey run 1. Acquisition parser checked every Initial GCM tag;
  packets grouped by DCID before CRYPTO reassembly. Only the SNI host bytes were
  replaced with a same-length `example.invalid` name. No IP/port/header endpoints
  are retained. This is decrypted measured CRYPTO, not a generated profile hello.
- `chrome157-h2.json`: same survey, TCP run 1, first navigation. SETTINGS/window
  bytes preserved; HPACK bytes containing authority/path omitted. Ordered request
  header names and safe values come from independently decoded acquisition data.
  Sensitive values are redacted. Navigation is deliberately a negative reference
  for the legacy fetch POST header shape.
- `rfc9001-client-initial.hex`: the 1200-byte published Client Initial test packet
  from [RFC 9001 Appendix A.2](https://www.rfc-editor.org/rfc/rfc9001.html#name-client-initial).
  It independently checks Initial keys, header protection and GCM authentication.
  It is a protocol known-answer vector, not a browser measurement.

- `rfc9369-client-initial.hex`: QUIC v2's corresponding published 1200-byte
  [RFC 9369 Appendix A.2](https://www.rfc-editor.org/rfc/rfc9369.html#name-client-initial)
  test packet, checking its distinct salt and key labels.

`PROVENANCE.json` pins the sanitized JSON SHA-256 hashes. Original capture
receipts/endpoints remain outside the package. Redacted names and changed request
contexts must not be interpreted as measurements of those replacement targets.

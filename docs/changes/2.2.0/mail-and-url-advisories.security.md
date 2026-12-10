Outgoing mail: Forge's SMTP client, the `lettre` crate, moves from 0.11.23 to
0.11.25 (RUSTSEC-2026-0560 to RUSTSEC-2026-0565). Before, someone between
Forge and a mail server reached with `starttls` could forge the server's
replies, so that a message the server refused looked sent; a malicious or
impersonated server could exhaust Forge's memory with a reply that never
ends, or make the task sending the message panic; and a message for an
address with a quoted local part (`"d "@example.com`) went to another mailbox
(`d@example.com`). The `url` crate moves from 2.5.8 to 2.5.9
(RUSTSEC-2026-0592): taking the origin of a URL of thousands of nested
`blob:` prefixes overflowed the stack, which ends the process. Forge takes
the origin only of URLs an administrator enters (a proxy's remote URL, the
mail service's OAuth issuer) and of its own base URL. A scanner may still
report `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620), which apt's signing
keys use: the faulty AVX-512 code is compiled by a nightly Rust compiler
only, and Forge is built with a stable one.

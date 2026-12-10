Outgoing mail: Forge's SMTP client, the `lettre` crate, moves from 0.11.25 to
0.11.26 (RUSTSEC-2026-0665 to RUSTSEC-2026-0669), so that a scanner no
longer reports it. Forge has none of the uses the five advisories are about:
it sends its own short messages, sets no custom headers, greets the mail
server with the machine's host name, and neither reads mail from files nor
runs as WebAssembly. With the update, an email address is refused when the
part after `@` is an address literal that is not an IP address, or an
internationalized domain that is not a valid host name, in the email
settings and as a user's address alike.

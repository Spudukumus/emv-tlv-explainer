---
status: accepted, amended by ADR-0009 (no AI model at runtime, so Masking now protects responses and logs; see ADR-0008)
---

# Mask cardholder data before Claude and logs

The project uses public and synthetic data only, but nothing stops a user pasting real card data. We mask every Sensitive Tag's value in the Decode Tree (keeping its length and format) before it is sent to Claude or written to any log, rather than relying on a disclaimer alone or rejecting the input outright, so real cardholder data never leaves the parser while the structure can still be explained.

## Considered Options

- **Policy only** (disclaimer): rejected; nothing prevents real PANs reaching Claude and Azure logs.
- **Detect and reject** (Luhn-valid PAN not on a test BIN): rejected; blocks legitimate learning use and depends on a BIN list we'd have to maintain.

## Consequences

- The Sensitive Tag list is broader than the obvious PAN/Track 2 tags (expiry, effective date, service code, Track 2 variants), following PCI DSS's definition of cardholder data, and lives as `sensitive: true` in the Tag Dictionary.
- Proprietary Tags are swept for Luhn-valid digit runs and masked when one is found, since a PAN can hide in undocumented tags.
- Tests assert no Sensitive Tag value ever appears in the payload sent to Claude or in a log line; these tests are what enforce this ADR.
- Logs carry metadata only (input length and kind, Flag codes, cache hit, Claude latency and tokens), never the input itself, masked or not: masked input can still identify a card, and users can re-paste to reproduce.

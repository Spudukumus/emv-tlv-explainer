---
status: accepted (amends ADR-0007)
---

# Bounded input: a 64 KiB request body and 32 levels of nesting

The 4 KiB cap bounded decoded bytes but not the raw request (whitespace in the hex is allowed, so a 5 MB body was parsed and answered) or the recursive work (600 levels of nesting in 2,233 bytes raised a `RecursionError` and a 500). A request body over 64 KiB is now refused with 413 before JSON parsing, with a sanitised `detail` that never echoes the body. Nesting deeper than 32 levels is Malformed Input: decoding stops at the first Template whose children would sit at depth 33 (top-level Data Objects are depth 1), the partial Decode Tree comes back with a structural `nesting-too-deep` Flag (severity `error`) at that Template's tag offset, and it is still explained, as ADR-0007 does for other structural failures.

## Considered Options

- **422 for an oversized body**, keeping ADR-0007's single error status: rejected; the body is refused before its content is looked at, which is what 413 says.
- **422 for deep nesting**: rejected; ADR-0007's reason holds, since "why won't this decode?" is still worth answering.
- **Iterative rewrite of the parser and walks**: not needed; at 32 levels recursion depth and rebuilt-value copies stay small.

## Consequences

- 64 KiB leaves room for whitespace-formatted 4 KiB input; real EMV data nests about 4 levels deep.
- The `nesting-too-deep` Note cites EMV Book 3 v4.4 Annex B for what nesting is and this ADR for the limit, since the limit is the service's policy rather than EMV's.

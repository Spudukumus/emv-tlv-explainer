---
status: accepted (amends ADR-0001 and ADR-0008)
---

# Proprietary Templates are swept and masked as a whole

ADR-0001 sweeps Proprietary Tags for Luhn-valid digit runs, but only primitive ones: a Proprietary Template holding a known non-sensitive tag (e.g. `FF01` › `9F10`) returned a PAN unmasked in the child and in the Template's rebuilt value. We now sweep each Proprietary Template's whole raw value, and on a hit mask every descendant leaf, known tags included, because a digit run can straddle children or headers and cannot always be pinned on one leaf. Over-masking is the safe direction for a learning tool.

## Considered Options

- **Mask only the leaf holding the run**: rejected; a run can cross child boundaries or include header bytes, so attribution is unreliable.
- **Drop descendant values and show structure only**: rejected; it breaks ADR-0008's same-length `X` form for no extra safety.

## Consequences

- The sweep reads digits both as packed hex and as ASCII, where a single space or `-` between ASCII digits continues the run.
- The sweep covers the Template's whole raw value, including bytes after a decoding failure; on a hit every decoded descendant is masked.
- Each Proprietary Template is swept at its own level; a hit masks that Template's subtree only. Known Templates (`70`, `77`, …) are not swept as a whole; their rebuilt values carry the `X`s up from below.
- Masked leaves keep the existing rule: no Interpretation and no semantic Flags, so a TVR inside a hit Proprietary Template loses its bit meanings.

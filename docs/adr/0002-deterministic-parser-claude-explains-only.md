---
status: superseded by ADR-0009
---

# Deterministic parser; Claude explains only

Decoding is done by our own parser, which produces the Decode Tree, its Interpretations and its Flags; Claude receives only the masked Decode Tree and writes the Explanation. We do not let Claude decode raw hex, interpret bits, or raise Flags, because deterministic decoding is testable and reproducible, Claude cannot invent tags, bit meanings or findings, and Masking (ADR-0001) has a single place to happen.

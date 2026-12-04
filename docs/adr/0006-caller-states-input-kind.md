# The caller states the input kind; we never auto-detect it

Every submission carries a required `kind` (`tlv` for TLV Data, `response` for a Card Response) instead of the service guessing whether trailing bytes are a Status Word. TLV Data can legitimately end in bytes that look like a Status Word (e.g. `...90 00`), and a wrong guess would produce wrong Flags, which goes against the parser's rule of decoding structurally and never guessing (ADR-0002, ADR-0003).

## Considered Options

- **Auto-detect** (TLV Data if the whole input parses, else a Card Response if the last two bytes look like SW1 SW2): rejected as ambiguous.
- **Auto-detect with an optional override**: rejected; the default would still guess.

## Consequences

- A UI may preselect a kind for convenience, but the API never infers one.

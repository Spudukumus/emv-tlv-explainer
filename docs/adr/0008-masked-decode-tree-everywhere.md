# The masked Decode Tree is the only one that leaves the parser

ADR-0001 masks Sensitive Tags before any log write. We go further: every response also carries the masked Decode Tree, so no real cardholder value is ever returned, stored or logged by the service. The caller loses nothing, since they already hold the bytes they pasted, and the HTML page can show those from its own input box without a server round trip.

## Considered Options

- **Raw values to the caller, masked only for logs**: rejected; two trees to keep apart, and a real PAN would travel in every response.
- **Keep the BIN and last 4 digits**, as PCI DSS allows for display: rejected; no explanatory gain, and part of the PAN would leave the parser.
- **Mask only the decimal digits, keeping hex letters `A`–`F`** (so Track 2's `D` separator and `F` padding stay visible): rejected; in the hex display of an ASCII value such as Cardholder Name (`5F20`), the surviving letters would leak half-bytes of the name.

## Consequences

- A masked value keeps its byte length, but every hex character of its displayed form becomes `X`, Track 2's `D` separator and `F` padding included; its node is marked `masked: true`. The value's format is not kept: the Tag Dictionary entry still says what the format is.
- A Template's displayed value is rebuilt from its children's masked values, so a Sensitive Tag's value cannot leak through the Template that holds it; the Template's own node is not marked `masked`.
- ADR-0001's tests reduce to checking that no digit sequence of the original value appears in any response or log line.

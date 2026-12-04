# The masked Decode Tree is the only one that leaves the parser

ADR-0001 masks Sensitive Tags before any log write. We go further: every response also carries the masked Decode Tree, so no real cardholder value is ever returned, stored or logged by the service. The caller loses nothing, since they already hold the bytes they pasted, and the HTML page can show those from its own input box without a server round trip.

## Considered Options

- **Raw values to the caller, masked only for logs**: rejected; two trees to keep apart, and a real PAN would travel in every response.
- **Keep the BIN and last 4 digits**, as PCI DSS allows for display: rejected; no explanatory gain, and part of the PAN would leave the parser.

## Consequences

- A masked value keeps its byte length, replaces every digit with `X` in its displayed form, and is marked `masked: true` on its node.
- ADR-0001's tests reduce to checking that no digit sequence of the original value appears in any response or log line.

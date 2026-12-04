# Malformed Input returns 200 with a partial Decode Tree and is still explained

Hex that fails TLV decoding (for example, a length that overruns the data) is Malformed Input: it gets HTTP 200 with the Decode Tree up to the failing byte offset, a structural Flag, and an Explanation. Only Rejected Input (empty, non-hex, an odd number of hex digits, or more than 4 KiB of decoded bytes) gets a 422 and nothing else. "Why won't this decode?" is one of the most useful questions a beginner has, and a 4xx would throw away the answer.

## Consequences

- Clients must check Flags, not just the status code, to tell whether input decoded cleanly.
- The 4 KiB cap covers any real Card Response (256 bytes at most) and many concatenated Records, while bounding parser work.

# EMV TLV Explainer

Decodes EMV chip-card data submitted as hex and explains it in plain English for people new to EMV byte-level detail.

## Input

**TLV Data**:
A hex string of BER-TLV-encoded Data Objects submitted by a user, with no Status Word.
_Avoid_: Record, blob, payload

**Card Response**:
The bytes a card returns to a command (an R-APDU): optional TLV Data followed by a Status Word.
_Avoid_: APDU response, reply

**Status Word**:
The two trailing bytes (SW1 SW2) of a Card Response that report the command's outcome, e.g. `9000`.
_Avoid_: Return code, SW

**Record**:
The data a card returns for a READ RECORD command, wrapped in template `70`. Used in this EMV sense only.
_Avoid_: Using "record" for any TLV Data

**Kind**:
The caller's statement of what a submission is: `tlv` (TLV Data) or `response` (a Card Response). Always given by the caller, never inferred.
_Avoid_: Type, format, mode

**Malformed Input**:
Valid hex that fails TLV decoding, including nesting deeper than 32 levels; it still yields a partial Decode Tree with a structural Flag, and is still explained.
_Avoid_: Invalid input, bad data

**Rejected Input**:
A submission that cannot be decoded at all (empty, non-hex, an odd number of hex digits, more than 4 KiB of decoded bytes, or a Card Response shorter than its 2-byte Status Word); it gets a 422 and no Decode Tree. A request body over 64 KiB is refused with a 413 before it is parsed.
_Avoid_: Invalid input, error input

## Structure

**Data Object**:
One tag-length-value element in TLV Data.
_Avoid_: Field, element, TLV

**Template**:
A constructed Data Object whose value holds further Data Objects, e.g. `70` or `77`.
_Avoid_: Container, group

**Tag Dictionary**:
The curated, source-attributed list of known tags shipped in the repo, giving each tag's name and format. The format is an EMV Book 3 format code, or `payment-system-defined` where Book 3 leaves it to the payment systems (e.g. `89`, Authorisation Code).
_Avoid_: Tag list, spec, EMV dictionary

**Proprietary Tag**:
A tag that is not in the Tag Dictionary, typically scheme- or issuer-specific; decoded structurally and labelled unknown, never guessed.
_Avoid_: Unknown tag, custom tag

**Decode Tree**:
The parser's deterministic output: every Data Object with its tag, length, value and Tag Dictionary entry, nested by Template; for malformed input, everything decoded up to the failing byte offset.
_Avoid_: Parse result, AST, decoded data

**Interpretation**:
The parser's bit- or code-level meaning of a Data Object's value, e.g. each set bit of TVR (`95`) or the name of a currency code, for a curated set of tags.
_Avoid_: Decoding, translation, meaning

**Flag**:
A rule-based finding the parser attaches to the Decode Tree: structural (e.g. a length overrunning the data, a non-`9000` Status Word) or semantic (e.g. a TVR bit showing failed offline authentication)._Avoid_: Warning, anomaly, alert, issue

## Protection

**Sensitive Tag**:
A tag whose value is cardholder data, marked `sensitive: true` in the Tag Dictionary: `5A`, `56`, `57`, `5F20`, `5F24`, `5F25`, `5F30`, `9F0B`, `9F1F`, `9F20`, `9F6B`. Any Proprietary Tag whose value contains a Luhn-valid digit run, as packed digits or ASCII, is treated as one too; for a Proprietary Template, every Data Object inside it is then masked.
_Avoid_: PII tag, secret tag

**Masking**:
Replacing a Sensitive Tag's value in the Decode Tree with a placeholder of the same byte length (every hex character shown as `X`, node marked `masked: true`) before the Decode Tree leaves the parser, so responses and logs only ever carry masked values.
_Avoid_: Redaction, scrubbing, sanitising

## Output

**Explanation**:
The parser's plain-English account of a masked Decode Tree, assembled from Notes: an overall summary filled from a fixed template, a Note per Flag on why it matters, and Notes per Data Object.
_Avoid_: Summary, interpretation, analysis

**Note**:
A curated piece of plain-English text written for one tag, Interpretation value, Flag or Status Word, from which Explanations are assembled. Every Note records a public source for the facts it states.
_Avoid_: Description, comment, blurb

**Status Word List**:
The curated, source-attributed list of a Note per Status Word, shipped in the repo next to the Tag Dictionary, keyed by an exact value (e.g. `6A82`) or a pattern in which `x` stands for any hex digit (e.g. `6Cxx`); a Status Word not in it is shown without a Note, never guessed.
_Avoid_: Status codes, SW table, error list

**Flag Catalogue**:
The curated list of every Flag code the parser can raise, each with its Note and source, shipped in the repo next to the Tag Dictionary.
_Avoid_: Rules list, error codes

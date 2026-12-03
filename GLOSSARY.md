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

## Structure

**Data Object**:
One tag-length-value element in TLV Data.
_Avoid_: Field, element, TLV

**Template**:
A constructed Data Object whose value holds further Data Objects, e.g. `70` or `77`.
_Avoid_: Container, group

**Tag Dictionary**:
The curated, source-attributed list of known tags shipped in the repo, giving each tag's name and format.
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
A rule-based finding the parser attaches to the Decode Tree: structural (e.g. a length overrunning the data, a non-`9000` Status Word) or semantic (e.g. a TVR bit showing failed offline authentication). Claude explains Flags but never raises them.
_Avoid_: Warning, anomaly, alert, issue

## Protection

**Sensitive Tag**:
A tag whose value is cardholder data, marked `sensitive: true` in the Tag Dictionary: `5A`, `56`, `57`, `5F20`, `5F24`, `5F25`, `5F30`, `9F1F`, `9F20`, `9F6B`. Any Proprietary Tag whose value contains a Luhn-valid digit run is treated as one too.
_Avoid_: PII tag, secret tag

**Masking**:
Replacing a Sensitive Tag's value in the Decode Tree with a placeholder that keeps its length and format, before any Claude call or log write.
_Avoid_: Redaction, scrubbing, sanitising

## Output

**Explanation**:
Claude's structured, plain-English account of a masked Decode Tree: an overall summary, a note per Flag on why it matters, and optional notes per Data Object.
_Avoid_: Summary, interpretation, analysis

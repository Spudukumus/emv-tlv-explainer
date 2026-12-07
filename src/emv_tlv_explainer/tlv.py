"""Decode BER-TLV TLV Data, or a Card Response, into a Decode Tree."""
from dataclasses import dataclass
from enum import StrEnum

from emv_tlv_explainer.interpretations import (
    Interpretation,
    format_length,
    interpret,
)
from emv_tlv_explainer.masking import is_sensitive, mask

# BER-TLV bit masks (ISO/IEC 8825-1, as used by EMV Book 3 Annex B).
CONSTRUCTED = 0x20  # first tag byte: the value holds further Data Objects
TAG_NUMBER_FOLLOWS = 0x1F  # first tag byte: more tag bytes follow
MORE_TAG_BYTES = 0x80  # subsequent tag byte: another tag byte follows
LONG_FORM_LENGTH = 0x80  # first length byte: the low bits count the length bytes
# EMV Book 3 Annex B: a length field is at most 3 bytes (81 xx or 82 xx xx).
MAX_SUBSEQUENT_LENGTH_BYTES = 2
# EMV Book 3 v4.4 Annex B: 00 bytes may pad before, between and after Data
# Objects; where a tag is expected, they are skipped.
PADDING_BYTE = 0x00
# ADR-0011: top-level Data Objects sit at depth 1, and none may sit deeper than
# 32. This bounds every recursive walk of the Decode Tree.
MAX_NESTING_DEPTH = 32


@dataclass
class DataObject:
    tag: str
    length: int
    value: str
    children: list["DataObject"]
    masked: bool = False
    interpretation: Interpretation | None = None


class FlagCode(StrEnum):
    """Every Flag code the parser can raise; each has a Flag Catalogue entry."""

    LENGTH_OVERRUNS_DATA = "length-overruns-data"
    TRUNCATED_TAG = "truncated-tag"
    TRUNCATED_LENGTH = "truncated-length"
    BAD_LONG_FORM_LENGTH = "bad-long-form-length"
    STATUS_WORD_NOT_9000 = "status-word-not-9000"
    VALUE_LENGTH_WRONG_FOR_FORMAT = "value-length-wrong-for-format"
    OFFLINE_DATA_AUTHENTICATION_NOT_PERFORMED = (
        "offline-data-authentication-not-performed"
    )
    OFFLINE_DATA_AUTHENTICATION_FAILED = "offline-data-authentication-failed"
    CARD_ON_EXCEPTION_FILE = "card-on-exception-file"
    APPLICATION_EXPIRED = "application-expired"
    CARDHOLDER_VERIFICATION_FAILED = "cardholder-verification-failed"
    PIN_TRY_LIMIT_EXCEEDED = "pin-try-limit-exceeded"
    ISSUER_AUTHENTICATION_FAILED = "issuer-authentication-failed"
    CRYPTOGRAM_AAC_DECLINED = "cryptogram-aac-declined"
    CVM_FAILED = "cvm-failed"
    NESTING_TOO_DEEP = "nesting-too-deep"


@dataclass
class Flag:
    code: FlagCode
    offset: int


@dataclass
class Decoded:
    tree: list[DataObject]
    flags: list[Flag]
    status_word: str | None = None


# EMV Book 3 6.3.5: a Card Response ends in a two-byte Status Word, 9000 on success.
STATUS_WORD_BYTES = 2
SUCCESS_STATUS_WORD = "9000"


def decode(data: bytes) -> Decoded:
    """Decode TLV Data, masking every Sensitive Tag's value.

    Malformed Input stops decoding at the failing tag or length field: the tree
    holds every Data Object decoded before it, and a Flag gives that field's
    byte offset.

    A Data Object whose value has the wrong length for its tag's format gets a
    Flag at its length field and no Interpretation; decoding carries on.
    """
    flags = []
    objects, flag = _decode_with_headers(data, 0, flags)
    if flag:
        flags.append(flag)
    tree = [data_object for _, data_object in objects]
    return Decoded(tree=tree, flags=flags)


def decode_card_response(data: bytes) -> Decoded:
    """Split a Card Response's trailing Status Word off and decode the TLV Data
    before it, which may be empty.

    A Status Word other than 9000 raises a Flag at SW1's byte offset. The caller
    guarantees at least the two Status Word bytes.
    """
    tlv_data = data[:-STATUS_WORD_BYTES]
    decoded = decode(tlv_data)
    decoded.status_word = data[-STATUS_WORD_BYTES:].hex().upper()
    if decoded.status_word != SUCCESS_STATUS_WORD:
        decoded.flags.append(Flag(FlagCode.STATUS_WORD_NOT_9000, len(tlv_data)))
    return decoded


def _decode_with_headers(
    data: bytes,
    base: int,
    flags: list[Flag],
    in_masked_subtree: bool = False,
    depth: int = 1,
) -> tuple[list[tuple[str, DataObject]], Flag | None]:
    """Decode each Data Object along with the hex of its tag and length bytes.

    `base` is the offset of `data` within the whole input, so Flags carry
    absolute byte offsets. Flags that do not stop decoding are appended to
    `flags`; the Flag that stops it is returned. `in_masked_subtree` masks
    every primitive Data Object decoded, as inside a Proprietary Template that holds a
    Luhn-valid digit run. `depth` is the depth of the Data Objects in `data`: a
    Template there whose children would sit deeper than MAX_NESTING_DEPTH stops
    decoding, kept with no children.
    """
    objects = []
    i = 0
    while i < len(data):
        if data[i] == PADDING_BYTE:
            i += 1
            continue
        start = i
        i += 1
        if data[start] & TAG_NUMBER_FOLLOWS == TAG_NUMBER_FOLLOWS:
            while i < len(data) and data[i] & MORE_TAG_BYTES:
                i += 1
            if i >= len(data):
                return objects, Flag(FlagCode.TRUNCATED_TAG, base + start)
            i += 1
        tag = data[start:i]
        length_offset = i
        if i >= len(data):
            return objects, Flag(FlagCode.TRUNCATED_LENGTH, base + length_offset)
        length = data[i]
        i += 1
        if length & LONG_FORM_LENGTH:
            length_bytes = length & ~LONG_FORM_LENGTH
            if not 1 <= length_bytes <= MAX_SUBSEQUENT_LENGTH_BYTES:
                flag = Flag(FlagCode.BAD_LONG_FORM_LENGTH, base + length_offset)
                return objects, flag
            if i + length_bytes > len(data):
                return objects, Flag(FlagCode.TRUNCATED_LENGTH, base + length_offset)
            length = int.from_bytes(data[i : i + length_bytes])
            i += length_bytes
        if i + length > len(data):
            return objects, Flag(FlagCode.LENGTH_OVERRUNS_DATA, base + length_offset)
        header = data[start:i].hex().upper()
        value = data[i : i + length]
        value_offset = i
        i += length
        tag_hex = tag.hex().upper()
        if tag[0] & CONSTRUCTED:
            # A value of only 00 padding holds no Data Object, like an empty one.
            holds_data_object = any(byte != PADDING_BYTE for byte in value)
            if depth == MAX_NESTING_DEPTH and holds_data_object:
                # ADR-0011: its children would sit too deep, so none decode.
                children_with_headers = []
                flag = Flag(FlagCode.NESTING_TOO_DEEP, base + start)
            else:
                # ADR-0010: a Proprietary Template's whole raw value is checked,
                # undecodable bytes included; if it holds a Luhn-valid digit run,
                # every Data Object inside it is masked.
                masks_subtree = in_masked_subtree or is_sensitive(tag_hex, value.hex().upper())
                children_with_headers, flag = _decode_with_headers(
                    value, base + value_offset, flags, masks_subtree, depth + 1
                )
            children = [child for _, child in children_with_headers]
            # A Template's value shows its children's masked values, never raw
            # ones, never bytes that failed to decode, and never 00 padding.
            value_hex = "".join(
                child_header + child.value
                for child_header, child in children_with_headers
            )
            masked = False
            interpretation = None
        else:
            flag = None
            children = []
            value_hex = value.hex().upper()
            masked = in_masked_subtree or is_sensitive(tag_hex, value_hex)
            if masked:
                value_hex = mask(value_hex)
            interpretation = None
            expected_length = format_length(tag_hex)
            if expected_length is not None and length != expected_length:
                flags.append(
                    Flag(FlagCode.VALUE_LENGTH_WRONG_FOR_FORMAT, base + length_offset)
                )
            elif not masked:
                interpretation, semantic_flags = interpret(tag_hex, value_hex)
                flags.extend(
                    Flag(FlagCode(code), base + value_offset + index)
                    for code, index in semantic_flags
                )
        objects.append(
            (
                header,
                DataObject(
                    tag=tag_hex,
                    length=length,
                    value=value_hex,
                    children=children,
                    masked=masked,
                    interpretation=interpretation,
                ),
            )
        )
        if flag:
            return objects, flag
    return objects, None

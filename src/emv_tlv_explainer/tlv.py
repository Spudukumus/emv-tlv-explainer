"""Decode BER-TLV TLV Data into a Decode Tree."""
from dataclasses import dataclass

from emv_tlv_explainer.masking import is_sensitive, mask

# BER-TLV bit masks (ISO/IEC 8825-1, as used by EMV Book 3 Annex B).
CONSTRUCTED = 0x20  # first tag byte: the value holds further Data Objects
TAG_NUMBER_FOLLOWS = 0x1F  # first tag byte: more tag bytes follow
MORE_TAG_BYTES = 0x80  # subsequent tag byte: another tag byte follows
LONG_FORM_LENGTH = 0x80  # first length byte: the low bits count the length bytes


@dataclass
class DataObject:
    tag: str
    length: int
    value: str
    children: list["DataObject"]
    masked: bool = False


def decode(data: bytes) -> list[DataObject]:
    """Decode TLV Data, masking every Sensitive Tag's value."""
    return [data_object for _, data_object in _decode_with_headers(data)]


def _decode_with_headers(data: bytes) -> list[tuple[str, DataObject]]:
    """Decode each Data Object along with the hex of its tag and length bytes."""
    objects = []
    i = 0
    while i < len(data):
        start = i
        i += 1
        if data[start] & TAG_NUMBER_FOLLOWS == TAG_NUMBER_FOLLOWS:
            while data[i] & MORE_TAG_BYTES:
                i += 1
            i += 1
        tag = data[start:i]
        length = data[i]
        i += 1
        if length & LONG_FORM_LENGTH:
            length_bytes = length & ~LONG_FORM_LENGTH
            length = int.from_bytes(data[i : i + length_bytes])
            i += length_bytes
        header = data[start:i].hex().upper()
        value = data[i : i + length]
        i += length
        tag_hex = tag.hex().upper()
        if tag[0] & CONSTRUCTED:
            children_with_headers = _decode_with_headers(value)
            children = [child for _, child in children_with_headers]
            # A Template's value shows its children's masked values, never raw ones.
            value_hex = "".join(
                child_header + child.value
                for child_header, child in children_with_headers
            )
            masked = False
        else:
            children = []
            value_hex = value.hex().upper()
            masked = is_sensitive(tag_hex, value_hex)
            if masked:
                value_hex = mask(value_hex)
        objects.append(
            (
                header,
                DataObject(
                    tag=tag_hex,
                    length=length,
                    value=value_hex,
                    children=children,
                    masked=masked,
                ),
            )
        )
    return objects


def count_data_objects(tree: list[DataObject]) -> int:
    """Count every Data Object in the tree, including those nested in Templates."""
    return sum(1 + count_data_objects(data_object.children) for data_object in tree)

"""Decode BER-TLV TLV Data into a Decode Tree."""
from dataclasses import dataclass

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


def decode(data: bytes) -> list[DataObject]:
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
        value = data[i : i + length]
        i += length
        children = decode(value) if tag[0] & CONSTRUCTED else []
        objects.append(
            DataObject(
                tag=tag.hex().upper(),
                length=length,
                value=value.hex().upper(),
                children=children,
            )
        )
    return objects


def count_data_objects(tree: list[DataObject]) -> int:
    """Count every Data Object in the tree, including those nested in Templates."""
    return sum(1 + count_data_objects(data_object.children) for data_object in tree)

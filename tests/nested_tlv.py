"""Builds deeply nested TLV Data for the nesting-limit tests (ADR-0011)."""


def nested_hex(levels: int, leaf: str = "9F07021234") -> str:
    """The hex of TLV Data whose deepest Data Object, `leaf`, sits at depth
    `levels`: wrapped in `levels - 1` E0 Templates, top-level Data Objects
    being depth 1."""
    data = bytes.fromhex(leaf)
    for _ in range(levels - 1):
        length = len(data)
        if length < 0x80:
            length_field = bytes([length])
        elif length <= 0xFF:
            length_field = bytes([0x81, length])
        else:
            length_field = bytes([0x82]) + length.to_bytes(2)
        data = bytes([0xE0]) + length_field + data
    return data.hex().upper()

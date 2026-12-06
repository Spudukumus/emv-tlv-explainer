"""The curated Interpretations of a set of tags (ADR-0003, ADR-0009).

Each tag's entry in interpretations.json takes one of three forms:

- `bits`: a Note per bit, keyed `"<byte>.<bit>"`; every set bit is reported.
- `bit_groups`: a Note per value of a group of bits in one byte, picked out by
  a mask; set bits outside every group are reported too. A group with `unless`
  is left out when another group of bits takes one of the listed values, and a
  value with `note_when` takes the first of its alternative Notes whose
  condition holds.
- `codes`: a Note per whole value, such as an ISO 4217 currency code.

A bit or code not in the curated table is reported as unlisted or gets no
Interpretation; it is never given a guessed meaning.
"""

import json
from dataclasses import dataclass
from importlib.resources import files

BITS_PER_BYTE = 8
UNLISTED_BIT = "Set, but this bit's meaning is not in our list."

# A semantic Flag raised by an Interpretation: its Flag code, and the index
# within the value of the byte holding the bit or code that raised it.
type SemanticFlag = tuple[str, int]


@dataclass(frozen=True)
class Interpretation:
    meanings: list[str]
    source: str


def load_interpretations() -> dict[str, dict]:
    return json.loads(
        files("emv_tlv_explainer").joinpath("interpretations.json").read_text("utf-8")
    )


INTERPRETATIONS = load_interpretations()


def format_length(tag: str) -> int | None:
    """The byte length the format fixes, for a tag with an Interpretation."""
    spec = INTERPRETATIONS.get(tag)
    return None if spec is None else spec["length"]


def interpret(tag: str, value: str) -> tuple[Interpretation | None, list[SemanticFlag]]:
    """The tag's Interpretation, if it has one, and the semantic Flags it raises.

    A Flag code is raised at most once per byte. The caller checks the value's
    length against `format_length` first.
    """
    spec = INTERPRETATIONS.get(tag)
    if spec is None:
        return None, []
    if "codes" in spec:
        meanings, flags = interpret_code(spec["codes"], value)
    elif "bit_groups" in spec:
        meanings, flags = interpret_bit_groups(spec["bit_groups"], bytes.fromhex(value))
    else:
        meanings, flags = interpret_bits(spec, bytes.fromhex(value))
    if not meanings:
        return None, []
    unique_flags = list(dict.fromkeys(flags))
    return Interpretation(meanings=meanings, source=spec["source"]), unique_flags


def interpret_code(codes: dict, value: str) -> tuple[list[str], list[SemanticFlag]]:
    entry = codes.get(value)
    if entry is None:
        return [], []
    return [f"{value}: {entry['note']}."], []


def interpret_bit_groups(
    groups: list[dict], data: bytes
) -> tuple[list[str], list[SemanticFlag]]:
    meanings = []
    flags = []
    for group in groups:
        if "unless" in group and condition_holds(group["unless"], data):
            continue
        index = group["byte"] - 1
        key = masked_key(group, data)
        entry = group["values"].get(key)
        if entry is None:
            meanings.append(f"{group['name']}: value {key} is not in our list.")
            continue
        note = next(
            (
                variant["note"]
                for variant in entry.get("note_when", [])
                if condition_holds(variant, data)
            ),
            entry["note"],
        )
        meanings.append(f"{group['name']}: {note}")
        if "flag" in entry:
            flags.append((entry["flag"], index))
    for byte_number, byte in enumerate(data, start=1):
        covered = 0
        for group in groups:
            if group["byte"] == byte_number:
                covered |= int(group["mask"], 16)
        for bit in set_bits(byte & ~covered):
            meanings.append(f"Byte {byte_number} bit {bit}: {UNLISTED_BIT}")
    return meanings, flags


def masked_key(selector: dict, data: bytes) -> str:
    """The bits a selector's `byte` and `mask` pick out, as two hex digits."""
    return f"{data[selector['byte'] - 1] & int(selector['mask'], 16):02X}"


def condition_holds(condition: dict, data: bytes) -> bool:
    """Whether the masked bits of the condition's byte take one of its values."""
    return masked_key(condition, data) in condition["in"]


def interpret_bits(spec: dict, data: bytes) -> tuple[list[str], list[SemanticFlag]]:
    meanings = []
    flags = []
    for byte_number, byte in enumerate(data, start=1):
        for bit in set_bits(byte):
            entry = spec["bits"].get(f"{byte_number}.{bit}", {})
            meanings.append(
                f"Byte {byte_number} bit {bit}: {entry.get('note', UNLISTED_BIT)}"
            )
            if "flag" in entry:
                flags.append((entry["flag"], byte_number - 1))
    return meanings or [spec["no_bits_set"]], flags


def set_bits(byte: int) -> list[int]:
    """The set bits of a byte, numbered as EMV does: bit 8 first, bit 1 last."""
    return [bit for bit in range(BITS_PER_BYTE, 0, -1) if byte & (1 << (bit - 1))]

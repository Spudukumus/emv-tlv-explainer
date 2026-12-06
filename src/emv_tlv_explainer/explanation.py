"""The Explanation, assembled from curated Notes (ADR-0009).

It is built only from the masked Decode Tree and Flags as they leave the parser
(ADR-0008), so no cardholder value can reach it.
"""

from emv_tlv_explainer.tlv import CONSTRUCTED

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

# Response Message Template Format 1: primitive, so not a Template, but a
# top-level response format worth naming in the summary.
FORMAT_1_TAG = "80"

# Describes only how the parser treats the tag, so it states no fact that
# needs a public source (ADR-0003).

PROPRIETARY_TAG_NOTE = (
    "This tag is not in the Tag Dictionary, so it is a Proprietary Tag: decoded "
    "structurally, with no meaning guessed for it."
)


def assemble_explanation(
    kind: str, decode_tree: list[dict], flags: list[dict], status_word: dict | None
) -> dict:
    return {
        "summary": summary(kind, decode_tree, flags, status_word),
        "flags": [
            {"code": flag["code"], "note": flag["note"]}
            for flag in most_serious_first(flags)
        ],
        "data_objects": data_object_notes(decode_tree),
    }


def most_serious_first(flags: list[dict]) -> list[dict]:
    return sorted(flags, key=lambda flag: SEVERITY_RANK[flag["severity"]])


def data_object_notes(decode_tree: list[dict]) -> list[dict]:
    """A Note per Data Object, depth first in Decode Tree order."""
    notes = []
    for node in decode_tree:
        entry = node["entry"]
        interpretation = node["interpretation"]
        notes.append(
            {
                "tag": node["tag"],
                "name": None if entry is None else entry.name,
                "note": PROPRIETARY_TAG_NOTE if entry is None else entry.note,
                "meanings": [] if interpretation is None else interpretation.meanings,
            }
        )
        notes.extend(data_object_notes(node["children"]))
    return notes


def summary(
    kind: str, decode_tree: list[dict], flags: list[dict], status_word: dict | None
) -> str:
    sentences = [
        kind_sentence(kind, status_word),
        top_level_sentence(decode_tree),
        counted(count_nodes(decode_tree), "Data Object") + ".",
        flag_sentence(flags),
    ]
    return " ".join(sentences)


def kind_sentence(kind: str, status_word: dict | None) -> str:
    if kind == "tlv":
        return "TLV Data."
    if status_word["meaning"] is None:
        return f"Card Response with an unrecognised Status Word {status_word['value']}."
    return (
        f"Card Response with Status Word {status_word['value']}: "
        f"{status_word['meaning']}"
    )


def top_level_sentence(decode_tree: list[dict]) -> str:
    """Names the top-level Templates and any top-level Format 1 response."""
    templates = [node for node in decode_tree if is_template(node["tag"])]
    format_1_nodes = [node for node in decode_tree if node["tag"] == FORMAT_1_TAG]
    format_1_sentence = (
        f"{format_1_nodes[0]['entry'].name} ({FORMAT_1_TAG})."
        if format_1_nodes
        else None
    )
    if not templates:
        return format_1_sentence or "No top-level Template."
    label = "Top-level Template" if len(templates) == 1 else "Top-level Templates"
    sentence = f"{label}: " + ", ".join(tag_and_name(node) for node in templates) + "."
    return f"{sentence} {format_1_sentence}" if format_1_sentence else sentence


def flag_sentence(flags: list[dict]) -> str:
    if not flags:
        return "No Flags."
    worst = most_serious_first(flags)[0]
    return (
        f"{counted(len(flags), 'Flag')}; the most serious is "
        f"{worst['code']} ({worst['severity']})."
    )


def is_template(tag: str) -> bool:
    return bool(int(tag[:2], 16) & CONSTRUCTED)


def tag_and_name(node: dict) -> str:
    name = "a Proprietary Tag" if node["entry"] is None else node["entry"].name
    return f"{node['tag']} ({name})"


def counted(total: int, noun: str) -> str:
    return f"{total} {noun}" if total == 1 else f"{total} {noun}s"


def count_nodes(decode_tree: list[dict]) -> int:
    return sum(1 + count_nodes(node["children"]) for node in decode_tree)

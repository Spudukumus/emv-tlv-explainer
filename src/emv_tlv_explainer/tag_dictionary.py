"""The curated Tag Dictionary (ADR-0003)."""

import json
from dataclasses import dataclass
from importlib.resources import files


@dataclass(frozen=True)
class TagEntry:
    name: str
    format: str
    sensitive: bool
    source: str
    note: str
    note_source: str


def load_tag_dictionary() -> dict[str, TagEntry]:
    raw = json.loads(
        files("emv_tlv_explainer").joinpath("tag_dictionary.json").read_text("utf-8")
    )
    return {tag: TagEntry(**entry) for tag, entry in raw.items()}


TAG_DICTIONARY = load_tag_dictionary()

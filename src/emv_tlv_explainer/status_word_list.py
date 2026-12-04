"""The curated Status Word List (ADR-0003, ADR-0009)."""

import json
from dataclasses import dataclass
from importlib.resources import files


@dataclass(frozen=True)
class StatusWordEntry:
    note: str
    source: str


def load_status_word_list() -> dict[str, StatusWordEntry]:
    raw = json.loads(
        files("emv_tlv_explainer").joinpath("status_word_list.json").read_text("utf-8")
    )
    return {value: StatusWordEntry(**entry) for value, entry in raw.items()}


STATUS_WORD_LIST = load_status_word_list()


def look_up_status_word(status_word: str) -> StatusWordEntry | None:
    """Find a Status Word's entry: an exact match first, else a pattern.

    In a pattern each `x` stands for any hex digit, e.g. `6Cxx` or `63Cx`; the
    pattern with the fewest `x` digits wins.
    """
    if status_word in STATUS_WORD_LIST:
        return STATUS_WORD_LIST[status_word]
    patterns = sorted(
        (p for p in STATUS_WORD_LIST if "x" in p), key=lambda p: p.count("x")
    )
    for pattern in patterns:
        if all(p in ("x", digit) for p, digit in zip(pattern, status_word)):
            return STATUS_WORD_LIST[pattern]
    return None

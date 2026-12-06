"""The curated Flag Catalogue (ADR-0007, ADR-0009)."""

import json
from dataclasses import dataclass
from importlib.resources import files
from typing import Literal

from emv_tlv_explainer.tlv import FlagCode

Severity = Literal["error", "warning", "info"]


@dataclass(frozen=True)
class FlagEntry:
    severity: Severity
    note: str
    source: str


def load_flag_catalogue() -> dict[FlagCode, FlagEntry]:
    raw = json.loads(
        files("emv_tlv_explainer").joinpath("flag_catalogue.json").read_text("utf-8")
    )
    return {FlagCode(code): FlagEntry(**entry) for code, entry in raw.items()}


FLAG_CATALOGUE = load_flag_catalogue()

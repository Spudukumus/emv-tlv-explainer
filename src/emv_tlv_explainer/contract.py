"""The published shape of POST /explain's responses (issue #31).

Field order follows the order the response has always been serialised in, so
publishing the shape leaves the JSON byte-for-byte as it was.
"""

from pydantic import BaseModel

from emv_tlv_explainer.flag_catalogue import Severity
from emv_tlv_explainer.tlv import FlagCode


class TagEntry(BaseModel):
    name: str
    format: str
    sensitive: bool
    source: str
    note: str
    note_source: str


class Interpretation(BaseModel):
    meanings: list[str]
    source: str


class DecodeTreeNode(BaseModel):
    tag: str
    length: int
    value: str
    masked: bool
    proprietary: bool
    entry: TagEntry | None
    interpretation: Interpretation | None
    children: list["DecodeTreeNode"]


class Flag(BaseModel):
    code: FlagCode
    severity: Severity
    offset: int
    note: str


class StatusWord(BaseModel):
    value: str
    meaning: str | None
    source: str | None


class FlagNote(BaseModel):
    code: FlagCode
    note: str


class DataObjectNote(BaseModel):
    tag: str
    name: str | None
    note: str
    meanings: list[str]


class Explanation(BaseModel):
    summary: str
    flags: list[FlagNote]
    data_objects: list[DataObjectNote]


class ExplainResponse(BaseModel):
    explanation: Explanation
    decode_tree: list[DecodeTreeNode]
    flags: list[Flag]
    status_word: StatusWord | None


class ErrorDetail(BaseModel):
    """One reason a request was refused. It never echoes the submitted input."""

    type: str
    loc: list[str | int]
    msg: str


class ErrorResponse(BaseModel):
    detail: list[ErrorDetail]

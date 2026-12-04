import logging
from typing import Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, field_validator, model_validator

from emv_tlv_explainer.flag_catalogue import FLAG_CATALOGUE
from emv_tlv_explainer.status_word_list import StatusWordEntry, look_up_status_word
from emv_tlv_explainer.tag_dictionary import TAG_DICTIONARY
from emv_tlv_explainer.tlv import (
    STATUS_WORD_BYTES,
    DataObject,
    Decoded,
    Flag,
    count_data_objects,
    decode,
    decode_card_response,
)

app = FastAPI()

# Metadata only: the input is never logged, masked or not (ADR-0001).
log = logging.getLogger("emv_tlv_explainer")


@app.exception_handler(RequestValidationError)
async def reject_without_echo(request: Request, exc: RequestValidationError):
    # FastAPI's default 422 echoes the submitted input; it may hold cardholder
    # data, and no response may carry it (ADR-0008).
    detail = [
        {"type": e["type"], "loc": list(e["loc"]), "msg": e["msg"]}
        for e in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": detail})


MAX_BYTES = 4096


class ExplainRequest(BaseModel):
    hex: str
    kind: Literal["tlv", "response"]

    @field_validator("hex")
    @classmethod
    def must_not_be_rejected_input(cls, value: str) -> str:
        digits = "".join(value.split())
        if not digits:
            raise ValueError("hex is empty")
        if any(c not in "0123456789abcdefABCDEF" for c in digits):
            raise ValueError("hex contains a non-hex character")
        if len(digits) % 2:
            raise ValueError("hex has an odd number of digits")
        if len(digits) // 2 > MAX_BYTES:
            raise ValueError(f"hex decodes to more than {MAX_BYTES} bytes")
        return digits

    @model_validator(mode="after")
    def a_card_response_must_hold_a_status_word(self) -> "ExplainRequest":
        if self.kind == "response" and len(self.hex) // 2 < STATUS_WORD_BYTES:
            raise ValueError("a Card Response is shorter than its 2-byte Status Word")
        return self


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/explain")
def explain(request: ExplainRequest):
    data = bytes.fromhex(request.hex)
    metadata = {"input_bytes": len(data), "kind": request.kind}
    log.info("explain %s", metadata, extra=metadata)
    if request.kind == "response":
        decoded = decode_card_response(data)
    else:
        decoded = decode(data)
    total = count_data_objects(decoded.tree)
    if decoded.status_word is None:
        return {
            "summary": f"TLV Data with {total} {data_object_noun(total)}.",
            **decode_tree_and_flags(decoded),
            "status_word": None,
        }
    entry = look_up_status_word(decoded.status_word)
    return {
        "summary": card_response_summary(total, decoded.status_word, entry),
        **decode_tree_and_flags(decoded),
        "status_word": {
            "value": decoded.status_word,
            "meaning": entry and entry.note,
            "source": entry and entry.source,
        },
    }


def decode_tree_and_flags(decoded: Decoded) -> dict:
    return {
        "decode_tree": [decode_tree_node(data_object) for data_object in decoded.tree],
        "flags": [flag_item(flag) for flag in decoded.flags],
    }


def data_object_noun(total: int) -> str:
    return "Data Object" if total == 1 else "Data Objects"


def card_response_summary(
    total: int, status_word: str, entry: StatusWordEntry | None
) -> str:
    counted = f"Card Response with {total} {data_object_noun(total)}"
    if entry is None:
        return f"{counted} and an unrecognised Status Word {status_word}."
    return f"{counted} and Status Word {status_word}: {entry.note}"


def flag_item(flag: Flag) -> dict:
    entry = FLAG_CATALOGUE[flag.code]
    return {
        "code": flag.code,
        "severity": entry.severity,
        "offset": flag.offset,
        "note": entry.note,
    }


def decode_tree_node(data_object: DataObject) -> dict:
    entry = TAG_DICTIONARY.get(data_object.tag)
    return {
        "tag": data_object.tag,
        "length": data_object.length,
        "value": data_object.value,
        "masked": data_object.masked,
        "proprietary": entry is None,
        "entry": entry,
        "interpretation": data_object.interpretation,
        "children": [decode_tree_node(child) for child in data_object.children],
    }

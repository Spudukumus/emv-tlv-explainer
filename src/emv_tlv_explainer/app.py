import logging
from typing import Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, field_validator

from emv_tlv_explainer.flag_catalogue import FLAG_CATALOGUE
from emv_tlv_explainer.tag_dictionary import TAG_DICTIONARY
from emv_tlv_explainer.tlv import DataObject, Flag, count_data_objects, decode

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
    kind: Literal["tlv"]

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


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/explain")
def explain(request: ExplainRequest):
    data = bytes.fromhex(request.hex)
    metadata = {"input_bytes": len(data), "kind": request.kind}
    log.info("explain %s", metadata, extra=metadata)
    decoded = decode(data)
    total = count_data_objects(decoded.tree)
    noun = "Data Object" if total == 1 else "Data Objects"
    return {
        "summary": f"TLV Data with {total} {noun}.",
        "decode_tree": [decode_tree_node(data_object) for data_object in decoded.tree],
        "flags": [flag_item(flag) for flag in decoded.flags],
    }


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
        "children": [decode_tree_node(child) for child in data_object.children],
    }

import logging
import sys
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, field_validator, model_validator

from emv_tlv_explainer import explanation
from emv_tlv_explainer.contract import ErrorResponse, ExplainResponse
from emv_tlv_explainer.flag_catalogue import FLAG_CATALOGUE
from emv_tlv_explainer.status_word_list import look_up_status_word
from emv_tlv_explainer.tag_dictionary import TAG_DICTIONARY
from emv_tlv_explainer.tlv import (
    STATUS_WORD_BYTES,
    DataObject,
    Flag,
    decode,
    decode_card_response,
)

app = FastAPI()

# ADR-0011: a body over 64 KiB is refused before JSON parsing. That leaves room
# for whitespace-formatted 4 KiB input.
MAX_BODY_BYTES = 65_536
BODY_TOO_LARGE = {
    "detail": [
        {
            "type": "body_too_large",
            "loc": ["body"],
            "msg": f"request body is over {MAX_BODY_BYTES} bytes",
        }
    ]
}


class RequestBodyLimit:
    """ASGI middleware refusing a request body over MAX_BODY_BYTES with 413.

    It reads the body, whether or not Content-Length announces it, and stops at
    the first byte over the limit; a body within it is replayed to the app. The
    413 never echoes the body, and nothing about it is logged.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        content_length = headers.get(b"content-length", b"")
        if content_length.isdigit() and int(content_length) > MAX_BODY_BYTES:
            await self.refuse(scope, receive, send)
            return
        messages = []
        size = 0
        more_body = True
        while more_body:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                break
            size += len(message.get("body", b""))
            if size > MAX_BODY_BYTES:
                await self.refuse(scope, receive, send)
                return
            more_body = message.get("more_body", False)

        async def replay():
            return messages.pop(0) if messages else await receive()

        await self.app(scope, replay, send)

    async def refuse(self, scope, receive, send):
        response = JSONResponse(status_code=413, content=BODY_TOO_LARGE)
        await response(scope, receive, send)


app.add_middleware(RequestBodyLimit)

# Metadata only: the input is never logged, masked or not (ADR-0001).
log = logging.getLogger("emv_tlv_explainer")
# uvicorn configures only its own loggers, and Container Apps collects only
# stdout and stderr, so this logger needs its own stdout handler.
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(logging.Formatter("%(levelname)s:     %(name)s %(message)s"))
log.addHandler(_handler)
log.setLevel(logging.INFO)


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


PAGE_HTML = (Path(__file__).parent / "page.html").read_text(encoding="utf-8")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def html_page():
    return PAGE_HTML


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post(
    "/explain",
    response_model=ExplainResponse,
    responses={
        413: {
            "model": ErrorResponse,
            "description": f"Request body over {MAX_BODY_BYTES} bytes",
        },
        422: {"model": ErrorResponse, "description": "Rejected Input"},
    },
)
def explain(request: ExplainRequest):
    data = bytes.fromhex(request.hex)
    if request.kind == "response":
        decoded = decode_card_response(data)
    else:
        decoded = decode(data)
    metadata = {
        "input_bytes": len(data),
        "kind": request.kind,
        "flags": [flag.code for flag in decoded.flags],
    }
    log.info("explain %s", metadata, extra=metadata)
    decode_tree = [decode_tree_node(data_object) for data_object in decoded.tree]
    flags = [flag_item(flag) for flag in decoded.flags]
    status_word = status_word_item(decoded.status_word)
    return {
        "explanation": explanation.assemble_explanation(
            request.kind, decode_tree, flags, status_word
        ),
        "decode_tree": decode_tree,
        "flags": flags,
        "status_word": status_word,
    }


def status_word_item(status_word: str | None) -> dict | None:
    if status_word is None:
        return None
    entry = look_up_status_word(status_word)
    return {
        "value": status_word,
        "meaning": entry and entry.note,
        "source": entry and entry.source,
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
        "interpretation": data_object.interpretation,
        "children": [decode_tree_node(child) for child in data_object.children],
    }

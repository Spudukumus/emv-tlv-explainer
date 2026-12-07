"""The published contract of POST /explain (issue #31).

The files in tests/contract/ hold each fixture's response bytes as the service
returned them before the response models existed: publishing the shape must not
change it. The padded-template and partial-template fixtures were added later
(issue #51), to pin that a Template's length is its encoded length, not its
value's.
"""

from pathlib import Path
from typing import NamedTuple

import pytest
from fastapi.testclient import TestClient
from json_schema import resolve, schema_errors

from emv_tlv_explainer.app import MAX_BODY_BYTES, app

client = TestClient(app)

CONTRACT = Path(__file__).parent / "contract"


class Fixture(NamedTuple):
    request: dict  # keyword arguments for the POST to /explain
    status: int


def json_body(hex_: str, kind: str) -> dict:
    return {"json": {"hex": hex_, "kind": kind}}


FIXTURES = {
    "tlv-data": Fixture(json_body("700B5F20034142439F07021234", "tlv"), 200),
    # Not in the Tag Dictionary: its entry and its Note's name are null.
    "proprietary-tag": Fixture(json_body("DF7F021234", "tlv"), 200),
    # TVR with SDA, CDA and Cardholder Verification failed: semantic Flags only.
    "semantic-flags-only": Fixture(json_body("95054400800000", "tlv"), 200),
    # The second Data Object's length overruns the data: a partial Decode Tree.
    "malformed-input": Fixture(json_body("50034142439F07051234", "tlv"), 200),
    # A Template whose declared length counts four bytes of 00 padding.
    "padded-template": Fixture(json_body("700750014100000000", "tlv"), 200),
    # A Template whose second Data Object's length overruns it: a partial
    # Decode Tree.
    "partial-template": Fixture(json_body("70065001419F0712", "tlv"), 200),
    "known-status-word": Fixture(
        json_body("770A82021980940408010100" "9000", "response"), 200
    ),
    "unknown-status-word": Fixture(json_body("9F07021234" "6F01", "response"), 200),
    "rejected-input": Fixture(json_body("zz", "tlv"), 422),
    "body-too-large": Fixture(
        {
            "content": b" " * (MAX_BODY_BYTES + 1),
            "headers": {"Content-Type": "application/json"},
        },
        413,
    ),
}


@pytest.fixture(scope="module")
def openapi() -> dict:
    return client.get("/openapi.json").json()


def published_schema(openapi: dict, status: int) -> dict:
    """The schema /openapi.json publishes for one of /explain's responses."""
    responses = openapi["paths"]["/explain"]["post"]["responses"]
    return responses[str(status)]["content"]["application/json"]["schema"]


def test_the_published_200_schema_requires_every_top_level_key(openapi):
    schema = resolve(published_schema(openapi, 200), openapi)

    assert set(schema["required"]) == {
        "explanation",
        "decode_tree",
        "flags",
        "status_word",
    }


@pytest.mark.parametrize("status", [422, 413])
def test_the_sanitised_error_envelope_is_published_for_each_error_status(
    openapi, status
):
    envelope = resolve(published_schema(openapi, status), openapi)
    detail = resolve(envelope["properties"]["detail"]["items"], openapi)

    # Never "input" or "ctx": an error response must not echo the submitted hex.
    assert set(detail["properties"]) == {"type", "loc", "msg"}
    assert set(detail["required"]) == {"type", "loc", "msg"}


@pytest.mark.parametrize("name", FIXTURES)
def test_each_fixture_returns_its_response_byte_for_byte_unchanged(name):
    response = client.post("/explain", **FIXTURES[name].request)

    assert response.status_code == FIXTURES[name].status
    assert response.content == (CONTRACT / f"{name}.json").read_bytes()


@pytest.mark.parametrize(
    ("name", "length", "value", "flag_codes"),
    [
        ("padded-template", 7, "500141", []),
        ("partial-template", 6, "500141", ["length-overruns-data"]),
    ],
)
def test_a_templates_length_is_as_encoded_and_its_value_leaves_out_padding_and_undecoded_bytes(
    name, length, value, flag_codes
):
    response = client.post("/explain", **FIXTURES[name].request).json()
    template = response["decode_tree"][0]

    assert (template["length"], template["value"]) == (length, value)
    assert [flag["code"] for flag in response["flags"]] == flag_codes


@pytest.mark.parametrize("name", FIXTURES)
def test_each_fixture_validates_against_the_published_schema(openapi, name):
    response = client.post("/explain", **FIXTURES[name].request)
    schema = published_schema(openapi, response.status_code)

    assert schema_errors(response.json(), schema, openapi) == []

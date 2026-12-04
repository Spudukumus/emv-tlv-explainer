import pytest
from fastapi.testclient import TestClient

from emv_tlv_explainer.app import app

client = TestClient(app)

BOOK_3 = "EMV Book 3 v4.4 (EMVCo), Annex A1 Data Elements Dictionary"


def test_explain_returns_the_nested_decode_tree_and_a_summary():
    response = client.post(
        "/explain", json={"hex": "700B5F20034142439F07021234", "kind": "tlv"}
    )

    assert response.status_code == 200
    assert response.json() == {
        "summary": "TLV Data with 3 Data Objects.",
        "decode_tree": [
            {
                "tag": "70",
                "length": 11,
                "value": "5F20034142439F07021234",
                "proprietary": False,
                "entry": {
                    "name": "READ RECORD Response Message Template",
                    "format": "var.",
                    "sensitive": False,
                    "source": BOOK_3,
                },
                "children": [
                    {
                        "tag": "5F20",
                        "length": 3,
                        "value": "414243",
                        "proprietary": False,
                        "entry": {
                            "name": "Cardholder Name",
                            "format": "ans",
                            "sensitive": True,
                            "source": BOOK_3,
                        },
                        "children": [],
                    },
                    {
                        "tag": "9F07",
                        "length": 2,
                        "value": "1234",
                        "proprietary": False,
                        "entry": {
                            "name": "Application Usage Control",
                            "format": "b",
                            "sensitive": False,
                            "source": BOOK_3,
                        },
                        "children": [],
                    },
                ],
            }
        ],
    }


def test_a_known_tag_carries_its_tag_dictionary_entry():
    response = client.post("/explain", json={"hex": "9F07021234", "kind": "tlv"})

    node = response.json()["decode_tree"][0]
    assert node["proprietary"] is False
    assert node["entry"]["name"] == "Application Usage Control"
    assert node["entry"]["format"] == "b"
    assert node["entry"]["sensitive"] is False
    assert node["entry"]["source"]


def test_a_tag_not_in_the_tag_dictionary_is_a_proprietary_tag():
    response = client.post("/explain", json={"hex": "DF7F021234", "kind": "tlv"})

    node = response.json()["decode_tree"][0]
    assert node["proprietary"] is True
    assert node["entry"] is None
    assert node["value"] == "1234"


@pytest.mark.parametrize(
    "body",
    [
        {"hex": "9F07021234"},
        {"hex": "9F07021234", "kind": "response"},
        {"hex": "9F07021234", "kind": "auto"},
    ],
    ids=["missing", "response-not-yet-supported", "unknown"],
)
def test_explain_rejects_a_kind_other_than_tlv(body):
    response = client.post("/explain", json=body)

    assert response.status_code == 422
    assert "decode_tree" not in response.json()


@pytest.mark.parametrize(
    "hex_",
    ["", "   ", "9F07021G34", "9F0702123", "DF01821001" + "AB" * 4097],
    ids=["empty", "whitespace-only", "non-hex", "odd-digits", "over-4-KiB"],
)
def test_explain_returns_422_for_rejected_input(hex_):
    response = client.post("/explain", json={"hex": hex_, "kind": "tlv"})

    assert response.status_code == 422
    assert "decode_tree" not in response.json()


def test_explain_ignores_whitespace_in_the_hex():
    response = client.post(
        "/explain", json={"hex": " 9F0 7\n02\t12 34 ", "kind": "tlv"}
    )

    assert response.status_code == 200
    node = response.json()["decode_tree"][0]
    assert (node["tag"], node["length"], node["value"]) == ("9F07", 2, "1234")


def test_explain_accepts_exactly_4_kib():
    value = "AB" * 4091
    response = client.post(
        "/explain", json={"hex": "DF01820FFB" + value, "kind": "tlv"}
    )

    assert response.status_code == 200
    assert response.json()["decode_tree"][0]["length"] == 4091


def test_explain_summary_uses_the_singular_for_one_data_object():
    response = client.post("/explain", json={"hex": "9F07021234", "kind": "tlv"})

    assert response.json()["summary"] == "TLV Data with 1 Data Object."


@pytest.mark.parametrize(
    "body",
    [
        {"hex": "5A0841111111111111111", "kind": "tlv"},
        {"hex": "5A084111111111111111"},
    ],
    ids=["rejected-input", "missing-kind"],
)
def test_a_422_never_echoes_the_submitted_hex(body):
    response = client.post("/explain", json=body)

    assert response.status_code == 422
    assert "4111111111111111" not in response.text

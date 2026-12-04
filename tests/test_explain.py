import logging
import re

import pytest
from fastapi.testclient import TestClient

from emv_tlv_explainer.app import TAG_DICTIONARY, app
from emv_tlv_explainer.flag_catalogue import FLAG_CATALOGUE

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
                "value": "5F2003XXXXXX9F07021234",
                "masked": False,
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
                        "value": "XXXXXX",
                        "masked": True,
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
                        "masked": False,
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
        "flags": [],
        "status_word": None,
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
        {"hex": "9F07021234", "kind": "auto"},
    ],
    ids=["missing", "unknown"],
)
def test_explain_rejects_a_missing_or_unknown_kind(body):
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


def test_a_sensitive_tag_is_masked_keeping_its_byte_length():
    response = client.post(
        "/explain", json={"hex": "5A084761739001010119", "kind": "tlv"}
    )

    node = response.json()["decode_tree"][0]
    assert node["tag"] == "5A"
    assert node["length"] == 8
    assert node["value"] == "XXXXXXXXXXXXXXXX"
    assert node["masked"] is True
    assert "4761739001010119" not in response.text


def test_a_proprietary_tag_hiding_a_luhn_valid_pan_is_masked():
    # The PAN sits between other bytes, as an issuer might pack it.
    response = client.post(
        "/explain", json={"hex": "BF0C0DDF010AAB4761739001010119FF", "kind": "tlv"}
    )

    template = response.json()["decode_tree"][0]
    node = template["children"][0]
    assert (node["tag"], node["proprietary"]) == ("DF01", True)
    assert node["value"] == "X" * 20
    assert node["masked"] is True
    assert template["value"] == "DF010A" + "X" * 20
    assert "4761739001010119" not in response.text


def test_explain_logs_the_input_length_and_kind_but_not_the_input(caplog):
    caplog.set_level(logging.DEBUG)

    client.post("/explain", json={"hex": "5A084761739001010119", "kind": "tlv"})

    explain_logs = [r for r in caplog.records if r.name == "emv_tlv_explainer"]
    assert [(r.input_bytes, r.kind) for r in explain_logs] == [(10, "tlv")]
    assert "5A084761739001010119" not in caplog.text


def ascii_hex(text: str) -> str:
    return text.encode("ascii").hex().upper()


# Synthetic cardholder data (a public test PAN), one value per Sensitive Tag.
SYNTHETIC_VALUES = {
    "5A": "4761739001010119",
    "56": ascii_hex("B4761739001010119^TEST/CARDHOLDER^2512201100000"),
    "57": "4761739001010119D25122011000000000000F",
    "5F20": ascii_hex("TEST/CARDHOLDER"),
    "5F24": "251231",
    "5F25": "220101",
    "5F30": "0201",
    "9F0B": ascii_hex("TEST/CARDHOLDER EXTENDED NAME"),
    "9F1F": ascii_hex("20110000098765"),
    "9F20": "201100000987654F",
    "9F6B": "4761739001010119D25122011000000000000F",
}
HIDDEN_IN_A_PROPRIETARY_TAG = ("DF01", "AB4761739001010119FF")


def digit_sequences(value: str) -> set[str]:
    """Every 4-digit window of the value, as hex and as decoded ASCII text."""
    text = bytes.fromhex(value).decode("ascii", errors="replace")
    windows = set()
    for form in (value, text):
        for run in re.findall(r"[0-9]{4,}", form):
            windows |= {run[i : i + 4] for i in range(len(run) - 3)}
    return windows


def encode_data_object(tag: str, value: str) -> str:
    return f"{tag}{len(value) // 2:02X}{value}"


def test_the_synthetic_values_cover_every_sensitive_tag():
    sensitive = {tag for tag, entry in TAG_DICTIONARY.items() if entry.sensitive}

    assert set(SYNTHETIC_VALUES) == sensitive


@pytest.mark.parametrize(
    ("tag", "value"),
    [*SYNTHETIC_VALUES.items(), HIDDEN_IN_A_PROPRIETARY_TAG],
)
def test_no_digit_sequence_of_cardholder_data_reaches_the_response_or_logs(
    tag, value, caplog
):
    caplog.set_level(logging.DEBUG)
    record = encode_data_object("70", encode_data_object(tag, value))

    response = client.post("/explain", json={"hex": record, "kind": "tlv"})

    assert response.status_code == 200
    node = response.json()["decode_tree"][0]["children"][0]
    assert (node["tag"], node["masked"]) == (tag, True)
    assert node["value"] == "X" * len(value)
    for sequence in digit_sequences(value):
        assert sequence not in response.text
        assert sequence not in caplog.text


@pytest.mark.parametrize(
    ("hex_", "code", "offset"),
    [
        (("5003414243" "9F07051234"), "length-overruns-data", 7),
        (("5003414243" "9F"), "truncated-tag", 5),
        (("5003414243" "9F07"), "truncated-length", 7),
        (("5003414243" "9F07801234"), "bad-long-form-length", 7),
    ],
    ids=["overrun", "truncated-tag", "truncated-length", "bad-long-form-length"],
)
def test_malformed_input_returns_200_a_partial_decode_tree_and_a_flag(
    hex_, code, offset
):
    response = client.post("/explain", json={"hex": hex_, "kind": "tlv"})

    assert response.status_code == 200
    body = response.json()
    assert [node["tag"] for node in body["decode_tree"]] == ["50"]
    assert body["flags"] == [
        {
            "code": code,
            "severity": "error",
            "offset": offset,
            "note": FLAG_CATALOGUE[code].note,
        }
    ]


def test_well_formed_input_has_no_flags():
    response = client.post("/explain", json={"hex": "9F07021234", "kind": "tlv"})

    assert response.json()["flags"] == []


def test_malformed_input_never_leaks_the_undecoded_bytes():
    # The PAN's length overruns its Template, so its raw bytes never decode.
    response = client.post(
        "/explain", json={"hex": "700A5A104761739001010119", "kind": "tlv"}
    )

    assert response.status_code == 200
    assert response.json()["decode_tree"][0]["value"] == ""
    assert "4761739001010119" not in response.text


EMV_STATUS_BYTES = "EMV Book 3 v4.4 (EMVCo), 6.3.5 Coding of the Status Bytes"


def test_a_card_response_splits_off_the_status_word_and_explains_it():
    # A GET PROCESSING OPTIONS response: AIP 1980 and AFL 08010100, then 9000.
    response = client.post(
        "/explain", json={"hex": "770A82021980940408010100" "9000", "kind": "response"}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["status_word"] == {
        "value": "9000",
        "meaning": "Process completed: the command succeeded.",
        "source": EMV_STATUS_BYTES,
    }
    [template] = body["decode_tree"]
    assert template["tag"] == "77"
    assert [child["tag"] for child in template["children"]] == ["82", "94"]
    assert template["value"] == "82021980940408010100"
    assert body["flags"] == []


def test_a_bare_error_status_word_returns_an_empty_tree_its_meaning_and_a_flag():
    response = client.post("/explain", json={"hex": "6A82", "kind": "response"})

    assert response.status_code == 200
    body = response.json()
    assert body["decode_tree"] == []
    assert body["status_word"] == {
        "value": "6A82",
        "meaning": "File or application not found.",
        "source": EMV_STATUS_BYTES,
    }
    assert body["flags"] == [
        {
            "code": "status-word-not-9000",
            "severity": "warning",
            "offset": 0,
            "note": FLAG_CATALOGUE["status-word-not-9000"].note,
        }
    ]


def test_a_card_response_shorter_than_a_status_word_is_rejected_input():
    response = client.post("/explain", json={"hex": "90", "kind": "response"})

    assert response.status_code == 422
    assert "decode_tree" not in response.json()


def test_an_unrecognised_status_word_is_shown_without_a_guessed_meaning():
    response = client.post(
        "/explain", json={"hex": "9F07021234" "6F01", "kind": "response"}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["status_word"] == {"value": "6F01", "meaning": None, "source": None}
    assert [(f["code"], f["offset"]) for f in body["flags"]] == [
        ("status-word-not-9000", 5)
    ]


@pytest.mark.parametrize(
    ("hex_", "summary"),
    [
        (
            ("770A82021980940408010100" "9000"),
            ("Card Response with 3 Data Objects and Status Word 9000: "
            "Process completed: the command succeeded."),
        ),
        (
            "6A82",
            ("Card Response with 0 Data Objects and Status Word 6A82: "
            "File or application not found."),
        ),
        (
            ("9F07021234" "6F01"),
            "Card Response with 1 Data Object and an unrecognised Status Word 6F01.",
        ),
    ],
    ids=["success", "bare-error", "unrecognised"],
)
def test_a_card_response_summary_names_the_status_word_and_its_meaning(hex_, summary):
    response = client.post("/explain", json={"hex": hex_, "kind": "response"})

    assert response.json()["summary"] == summary

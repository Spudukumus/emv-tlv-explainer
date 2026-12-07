import logging
import re

import pytest
from fastapi.testclient import TestClient
from nested_tlv import nested_hex

from emv_tlv_explainer.app import TAG_DICTIONARY, app
from emv_tlv_explainer.flag_catalogue import FLAG_CATALOGUE

client = TestClient(app)

BOOK_3 = "EMV Book 3 v4.4 (EMVCo), Annex A1 Data Elements Dictionary"


def test_explain_returns_the_nested_masked_decode_tree():
    response = client.post(
        "/explain", json={"hex": "700B5F20034142439F07021234", "kind": "tlv"}
    )

    assert response.status_code == 200
    body = response.json()
    del body["explanation"]
    assert body == {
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
                    "note": (
                        "The Template a card returns to a READ RECORD command, "
                        "holding the Data Objects stored in that record."
                    ),
                    "note_source": BOOK_3,
                },
                "interpretation": None,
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
                            "note": (
                                "The cardholder's name as held on the card. It is "
                                "cardholder data, so its value is masked here."
                            ),
                            "note_source": BOOK_3,
                        },
                        "interpretation": None,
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
                            "note": (
                                "The Application Usage Control: the issuer's limits "
                                "on where (domestic or international) and for which "
                                "services the card may be used."
                            ),
                            "note_source": BOOK_3,
                        },
                        "interpretation": None,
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


def test_explain_logs_the_flag_codes(caplog):
    caplog.set_level(logging.DEBUG)

    client.post("/explain", json={"hex": "6A82", "kind": "response"})

    explain_logs = [r for r in caplog.records if r.name == "emv_tlv_explainer"]
    assert [r.flags for r in explain_logs] == [["status-word-not-9000"]]
    assert "status-word-not-9000" in explain_logs[0].getMessage()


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
    assert body["explanation"]["summary"] == (
        "Card Response with an unrecognised Status Word 6F01. "
        "No top-level Template. 1 Data Object. "
        "1 Flag; the most serious is status-word-not-9000 (warning)."
    )


@pytest.mark.parametrize(
    ("hex_", "kind", "summary"),
    [
        (
            "700B5F20034142439F07021234",
            "tlv",
            ("TLV Data. "
            "Top-level Template: 70 (READ RECORD Response Message Template). "
            "3 Data Objects. No Flags."),
        ),
        (
            "9F07021234",
            "tlv",
            "TLV Data. No top-level Template. 1 Data Object. No Flags.",
        ),
        (
            "6F0070009F07021234",
            "tlv",
            ("TLV Data. Top-level Templates: "
            "6F (File Control Information (FCI) Template), "
            "70 (READ RECORD Response Message Template). "
            "3 Data Objects. No Flags."),
        ),
        (
            "FF0100",
            "tlv",
            ("TLV Data. Top-level Template: FF01 (a Proprietary Tag). "
            "1 Data Object. No Flags."),
        ),
        (
            ("770A82021980940408010100" "9000"),
            "response",
            ("Card Response with Status Word 9000: "
            "Process completed: the command succeeded. "
            "Top-level Template: 77 (Response Message Template Format 2). "
            "3 Data Objects. No Flags."),
        ),
        (
            ("8006198008010100" "9000"),
            "response",
            ("Card Response with Status Word 9000: "
            "Process completed: the command succeeded. "
            "Response Message Template Format 1 (80). "
            "1 Data Object. No Flags."),
        ),
        (
            "800219807700",
            "tlv",
            ("TLV Data. "
            "Top-level Template: 77 (Response Message Template Format 2). "
            "Response Message Template Format 1 (80). "
            "2 Data Objects. No Flags."),
        ),
        (
            "6A82",
            "response",
            ("Card Response with Status Word 6A82: File or application not found. "
            "No top-level Template. 0 Data Objects. "
            "1 Flag; the most serious is status-word-not-9000 (warning)."),
        ),
        (
            ("9F07021234" "6F01"),
            "response",
            ("Card Response with an unrecognised Status Word 6F01. "
            "No top-level Template. 1 Data Object. "
            "1 Flag; the most serious is status-word-not-9000 (warning)."),
        ),
        (
            # A TVR raising an info Flag, then a length overrunning the data.
            ("95058000000000" "9F07051234"),
            "tlv",
            ("TLV Data. No top-level Template. 1 Data Object. "
            "2 Flags; the most serious is length-overruns-data (error)."),
        ),
    ],
    ids=[
        "tlv-template", "tlv-no-template", "tlv-two-templates",
        "proprietary-template", "response-success", "response-format-1",
        "format-1-beside-template", "response-bare-error",
        "response-unrecognised", "malformed-most-serious-first",
    ],
)  # fmt: skip
def test_the_explanation_summary_is_filled_from_parser_facts(hex_, kind, summary):
    response = client.post("/explain", json={"hex": hex_, "kind": kind})

    assert response.json()["explanation"]["summary"] == summary


T0_SOURCE = (
    "EMV Book 1 v4.3 (EMVCo), 9.3.1.2 "
    "(in 9.3.1 Transportation of C-APDUs and R-APDUs by T=0)"
)
T0_ZERO_SW2_SOURCE = f"ISO/IEC 7816-3:2006, 12.2.6; {T0_SOURCE}"
BOOK_3_V4_3_STATUS_BYTES_SOURCE = (
    "EMV Book 3 v4.3 (EMVCo), 6.3.5 Coding of the Status Bytes, Table 4"
)
BOOK_3_V4_4_STATUS_BYTES_SOURCE = (
    "EMV Book 3 v4.4 (EMVCo), 6.3.5 Coding of the Status Bytes, Table 4"
)
BOOK_3_V4_4_CHAINING_SOURCE = (
    f"{BOOK_3_V4_4_STATUS_BYTES_SOURCE}; 6.5.13 Command Chaining"
)


def oracle_iso7816_source(constant: str) -> str:
    return (
        f"Oracle Java Card 3.2 API, javacard.framework.ISO7816.{constant} "
        "(corroborates the ISO/IEC 7816-4 interindustry meaning; "
        "ISO/IEC 7816-4 itself not checked)"
    )


@pytest.mark.parametrize(
    ("status_word", "meaning", "source"),
    [
        (
            "6100",
            ("256 more response bytes are waiting (SW2 00 means 256): on a T=0 "
            "link the terminal fetches them with GET RESPONSE. This is a "
            "transport step the terminal handles, not the command's final "
            "outcome."),
            T0_ZERO_SW2_SOURCE,
        ),
        (
            "6110",
            ("SW2 more response bytes are waiting: on a T=0 link the terminal "
            "fetches them with GET RESPONSE. This is a transport step the "
            "terminal handles, not the command's final outcome."),
            T0_SOURCE,
        ),
        (
            "6C00",
            ("Wrong length Le: on a T=0 link the terminal sends the command "
            "again with Le set to 00, which means 256, the exact number of "
            "bytes available. This is a transport step the terminal handles, "
            "not the command's final outcome."),
            T0_ZERO_SW2_SOURCE,
        ),
        (
            "6C10",
            ("Wrong length Le: on a T=0 link the terminal sends the command "
            "again with Le set to SW2, the exact number of bytes available. "
            "This is a transport step the terminal handles, not the command's "
            "final outcome."),
            T0_SOURCE,
        ),
        (
            "63C2",
            ("Counter in SW2's low digit (for example, after VERIFY it is the "
            "number of PIN tries left)."),
            BOOK_3_V4_3_STATUS_BYTES_SOURCE,
        ),
        (
            "6283",
            ("Selected file invalidated (for example, after SELECT the "
            "application is blocked)."),
            BOOK_3_V4_3_STATUS_BYTES_SOURCE,
        ),
        (
            "6983",
            ("Authentication method blocked (for example, after VERIFY the PIN "
            "try limit was reached)."),
            BOOK_3_V4_3_STATUS_BYTES_SOURCE,
        ),
        # Book 3 v4.4 6.3.5 Table 4, p. 48: the chaining status words (issue
        # #50). 6.5.12.5, p. 73: a chained VERIFY that fails returns 6800;
        # 10.5.6, p. 115: that chained VERIFY carries offline biometric data.
        # 6.5.13, p. 75: 6883 and 6884 are chaining's specific errors.
        (
            "6800",
            ("Command chaining failed (for example, after a chained VERIFY "
            "carrying biometric data)."),
            (f"{BOOK_3_V4_4_STATUS_BYTES_SOURCE}; "
            "6.5.12.5 Processing State Returned in the Response Message; "
            "10.5.6 Offline Biometric Verification Processing"),
        ),
        (
            "6883",
            ("Last command of a chain was expected but not received: the card "
            "received the earlier commands of a chain but not its last command."),
            BOOK_3_V4_4_CHAINING_SOURCE,
        ),
        (
            "6884",
            ("Command chaining not supported: the card does not accept a chain of "
            "several commands."),
            BOOK_3_V4_4_CHAINING_SOURCE,
        ),
        (
            "6700",
            "Wrong length: the card rejected the length the command gave.",
            oracle_iso7816_source("SW_WRONG_LENGTH"),
        ),
        (
            "6A86",
            ("Incorrect P1 or P2: the card rejected the command's parameter "
            "bytes P1 and P2."),
            oracle_iso7816_source("SW_INCORRECT_P1P2"),
        ),
        (
            "6D00",
            ("Instruction not supported: the card does not support the "
            "command's instruction byte (INS)."),
            oracle_iso7816_source("SW_INS_NOT_SUPPORTED"),
        ),
        (
            "6E00",
            ("Class not supported: the card does not support the command's "
            "class byte (CLA)."),
            oracle_iso7816_source("SW_CLA_NOT_SUPPORTED"),
        ),
        (
            "6F00",
            ("No precise diagnosis: the command failed and the card gave no "
            "more specific reason."),
            oracle_iso7816_source("SW_UNKNOWN"),
        ),
    ],
)  # fmt: skip
def test_a_status_word_is_shown_with_its_meaning_and_summarised(
    status_word, meaning, source
):
    response = client.post("/explain", json={"hex": status_word, "kind": "response"})

    body = response.json()
    assert body["status_word"] == {
        "value": status_word,
        "meaning": meaning,
        "source": source,
    }
    assert body["explanation"]["summary"] == (
        f"Card Response with Status Word {status_word}: {meaning} "
        "No top-level Template. 0 Data Objects. "
        "1 Flag; the most serious is status-word-not-9000 (warning)."
    )


TVR_SOURCE = (
    "EMV Book 3 v4.4 (EMVCo, October 2022), Annex C5 Terminal Verification Results, "
    "Table 46, pp. 179-181; https://www.emvco.com/specifications/?post_id=80375"
)


def explain_one(hex_: str) -> dict:
    response = client.post("/explain", json={"hex": hex_, "kind": "tlv"})
    assert response.status_code == 200
    return response.json()


def test_tvr_is_interpreted_bit_by_bit():
    # Byte 1 bit 8 (ODA not performed) and byte 4 bit 8 (over floor limit).
    body = explain_one("95058000008000")

    assert body["decode_tree"][0]["interpretation"] == {
        "meanings": [
            "Byte 1 bit 8: Offline data authentication was not performed.",
            "Byte 4 bit 8: The transaction exceeds the floor limit.",
        ],
        "source": TVR_SOURCE,
    }


@pytest.mark.parametrize(
    ("hex_", "meanings"),
    [
        (
            "95050000000001",
            ["Byte 5 bit 1: Set, but this bit's meaning is not in our list."],
        ),
        (
            "95050000000000",
            ["No bits set: the terminal recorded no failed checks or exceptions."],
        ),
    ],
    ids=["unlisted-bit", "no-bits"],
)
def test_tvr_names_an_unlisted_bit_and_an_all_clear_value_without_guessing(
    hex_, meanings
):
    body = explain_one(hex_)

    assert body["decode_tree"][0]["interpretation"]["meanings"] == meanings


@pytest.mark.parametrize(
    ("hex_", "interpretation"),
    [
        (
            "9B02E800",
            {
                "meanings": [
                    "Byte 1 bit 8: Offline data authentication was performed.",
                    "Byte 1 bit 7: Cardholder verification was performed.",
                    "Byte 1 bit 6: Card risk management was performed.",
                    "Byte 1 bit 4: Terminal risk management was performed.",
                ],
                "source": (
                    "EMV Book 3 v4.4 (EMVCo, October 2022), Annex C6 Transaction "
                    "Status Information, Table 47, p. 182; "
                    "https://www.emvco.com/specifications/?post_id=80375"
                ),
            },
        ),
        (
            "82021980",
            {
                "meanings": [
                    "Byte 1 bit 5: Cardholder verification is supported.",
                    "Byte 1 bit 4: Terminal risk management is to be performed.",
                    "Byte 1 bit 1: CDA is supported.",
                    "Byte 2 bit 8: Set, but this bit's meaning is not in our list.",
                ],
                "source": (
                    "EMV Book 3 v4.4 (EMVCo, October 2022), Annex C1 Application "
                    "Interchange Profile, Table 41, p. 173; "
                    "https://www.emvco.com/specifications/?post_id=80375"
                ),
            },
        ),
    ],
    ids=["tsi", "aip"],
)
def test_tsi_and_aip_are_interpreted_bit_by_bit_without_flags(hex_, interpretation):
    body = explain_one(hex_)

    assert body["decode_tree"][0]["interpretation"] == interpretation
    assert body["flags"] == []


def flag_codes_and_offsets(body: dict) -> list[tuple[str, int]]:
    return [(flag["code"], flag["offset"]) for flag in body["flags"]]


CID_SOURCE = (
    "EMV Book 3 v4.4 (EMVCo, October 2022), 6.5.5.4 GENERATE AC Data Field Returned "
    "in the Response Message, Table 15 Coding of Cryptogram Information Data, p. 59; "
    "https://www.emvco.com/specifications/?post_id=80375"
)


@pytest.mark.parametrize(
    ("cid", "meanings", "flags"),
    [
        (
            "80",
            [
                (
                    "Cryptogram type: ARQC (Authorisation Request Cryptogram): "
                    "the card asks to go online to the issuer for a decision."
                ),
                "Advice: no advice required.",
                "Reason: no information given.",
            ],
            [],
        ),
        (
            "0A",
            [
                (
                    "Cryptogram type: AAC (Application Authentication Cryptogram): "
                    "the card declined the transaction."
                ),
                "Advice: advice required.",
                "Reason: PIN Try Limit exceeded.",
            ],
            [("cryptogram-aac-declined", 3)],
        ),
        (
            "C7",
            [
                "Cryptogram type: value C0 is not in our list.",
                "Advice: no advice required.",
                "Reason: value 07 is not in our list.",
            ],
            [],
        ),
    ],
    ids=["arqc", "aac", "unlisted"],
)
def test_cid_is_interpreted_by_bit_group_and_an_aac_is_flagged(
    cid, meanings, flags
):
    body = explain_one("9F2701" + cid)

    assert body["decode_tree"][0]["interpretation"] == {
        "meanings": meanings,
        "source": CID_SOURCE,
    }
    assert flag_codes_and_offsets(body) == flags


CVM_RESULTS_SOURCE = (
    "EMV Book 4 v4.4 (EMVCo, October 2022), Annex A4 CVM Results, Table 33, p. 115; "
    "6.3.4.5 CVM Results, p. 49; https://www.emvco.com/specifications/?post_id=80373; "
    "EMV Book 3 v4.4 (EMVCo, October 2022), Annex C3 Cardholder Verification Rule "
    "Format, Tables 43 and 44, pp. 175-177; "
    "https://www.emvco.com/specifications/?post_id=80375"
)


@pytest.mark.parametrize(
    ("cvm_results", "meanings", "flags"),
    [
        (
            "1E0300",
            [
                "CVM performed: signature (paper).",
                "If this CVM is unsuccessful: fail cardholder verification.",
                "Condition: if the terminal supports the CVM.",
                "Result: unknown, as for a signature checked after the transaction.",
            ],
            [],
        ),
        (
            "410301",
            [
                "CVM performed: plaintext PIN verification by the card.",
                "If this CVM is unsuccessful: apply the next CV Rule.",
                "Condition: if the terminal supports the CVM.",
                "Result: failed.",
            ],
            [("cvm-failed", 5)],
        ),
        (
            "3F0000",
            ["CVM performed: no CVM performed.", "Result: unknown."],
            [],
        ),
        (
            "3F0001",
            ["CVM performed: no CVM performed.", "Result: failed."],
            [("cvm-failed", 5)],
        ),
        (
            "1F0302",
            [
                "CVM performed: no CVM required.",
                "If this CVM is unsuccessful: fail cardholder verification.",
                "Condition: if the terminal supports the CVM.",
                "Result: successful.",
            ],
            [],
        ),
    ],
    ids=[
        "signature", "failed-pin", "no-cvm-performed-unknown",
        "no-cvm-performed-failed", "no-cvm-required-successful",
    ],
)
def test_cvm_results_are_interpreted_and_a_failed_cvm_is_flagged(
    cvm_results, meanings, flags
):
    body = explain_one("9F3403" + cvm_results)

    assert body["decode_tree"][0]["interpretation"] == {
        "meanings": meanings,
        "source": CVM_RESULTS_SOURCE,
    }
    assert flag_codes_and_offsets(body) == flags


# Pinned as a literal, not read from FLAG_CATALOGUE: issue #49 is about this
# Note's wording being true whether a CVM failed or none was performed.
CVM_FAILED_NOTE = (
    "Cardholder verification failed. Either the Cardholder Verification Method "
    "(CVM) shown in these CVM Results failed, for example a wrong PIN, or, when "
    "they show no CVM performed, no CVM could be performed: no CV Rule in the "
    "card's CVM List had its condition met, or the terminal does not support or "
    "recognise any CVM whose condition was met."
)


@pytest.mark.parametrize(
    ("cvm_results", "meanings"),
    [
        (
            "3F0001",
            ["CVM performed: no CVM performed.", "Result: failed."],
        ),
        (
            "010001",
            [
                "CVM performed: plaintext PIN verification by the card.",
                "If this CVM is unsuccessful: fail cardholder verification.",
                "Condition: always.",
                "Result: failed.",
            ],
        ),
    ],
    ids=["no-cvm-performed-failed", "plaintext-pin-failed"],
)
def test_the_cvm_failed_note_holds_whether_a_cvm_failed_or_none_was_performed(
    cvm_results, meanings
):
    body = explain_one("9F3403" + cvm_results)

    assert body["decode_tree"][0]["interpretation"]["meanings"] == meanings
    assert [(f["code"], f["note"]) for f in body["flags"]] == [
        ("cvm-failed", CVM_FAILED_NOTE)
    ]
    assert body["explanation"]["flags"] == [
        {"code": "cvm-failed", "note": CVM_FAILED_NOTE}
    ]


@pytest.mark.parametrize(
    ("hex_", "interpretation"),
    [
        (
            "5F2A020978",
            {
                "meanings": ["0978: Euro (EUR)."],
                "source": "ISO 4217 Codes for the representation of currencies",
            },
        ),
        (
            "5F2A020840",
            {
                "meanings": ["0840: US Dollar (USD)."],
                "source": "ISO 4217 Codes for the representation of currencies",
            },
        ),
        (
            "9F1A020826",
            {
                "meanings": [
                    "0826: United Kingdom of Great Britain and Northern Ireland."
                ],
                "source": (
                    "ISO 3166-1 Codes for the representation of names of countries "
                    "(numeric codes)"
                ),
            },
        ),
    ],
    ids=["euro", "us-dollar", "united-kingdom"],
)
def test_currency_and_country_codes_are_named(hex_, interpretation):
    body = explain_one(hex_)

    assert body["decode_tree"][0]["interpretation"] == interpretation
    assert body["flags"] == []


@pytest.mark.parametrize(
    "hex_", ["5F2A020999", "9F1A020999", "5F2A0209A8"], ids=["currency", "country", "non-digit"]
)
def test_a_code_not_in_the_list_is_never_guessed(hex_):
    body = explain_one(hex_)

    assert body["decode_tree"][0]["interpretation"] is None
    assert body["flags"] == []


@pytest.mark.parametrize(
    ("hex_", "unlisted"),
    [
        ("9F27019000", "Byte 1 bit 5: Set, but this bit's meaning is not in our list."),
        ("9F34039E0300", "Byte 1 bit 8: Set, but this bit's meaning is not in our list."),
    ],
    ids=["cid-bit-5", "cvm-results-bit-8"],
)
def test_a_set_bit_outside_every_bit_group_is_named_without_guessing(hex_, unlisted):
    meanings = explain_one(hex_)["decode_tree"][0]["interpretation"]["meanings"]

    assert meanings[-1] == unlisted


def test_a_declined_generate_ac_response_shows_its_interpretations_and_flags():
    # Synthetic GENERATE AC response: CID 00 (AAC), TVR with failed CDA, euro.
    response = client.post(
        "/explain",
        json={
            "hex": ("7715" "9F270100" "95050400000000" "5F2A020978" "9F36020001")
            + "9000",
            "kind": "response",
        },
    )

    assert response.status_code == 200
    body = response.json()
    cid, tvr, currency, atc = body["decode_tree"][0]["children"]
    assert cid["interpretation"]["meanings"][0].startswith("Cryptogram type: AAC")
    assert tvr["interpretation"]["meanings"] == [
        "Byte 1 bit 3: Combined DDA/Application Cryptogram Generation (CDA) failed."
    ]
    assert currency["interpretation"]["meanings"] == ["0978: Euro (EUR)."]
    assert atc["interpretation"] is None
    assert flag_codes_and_offsets(body) == [
        ("cryptogram-aac-declined", 5),
        ("offline-data-authentication-failed", 8),
    ]


def test_tvr_bits_raise_semantic_flags_at_the_byte_holding_them():
    # Byte 1: SDA failed (b7) and CDA failed (b3); byte 3: CV not successful (b8).
    body = explain_one("95054400800000")

    assert flag_codes_and_offsets(body) == [
        ("offline-data-authentication-failed", 2),
        ("cardholder-verification-failed", 4),
    ]
    assert body["flags"][0]["severity"] == "warning"
    assert body["flags"][0]["note"] == (
        FLAG_CATALOGUE["offline-data-authentication-failed"].note
    )


@pytest.mark.parametrize(
    ("tvr", "code", "offset"),
    [
        ("8000000000", "offline-data-authentication-not-performed", 2),
        ("4000000000", "offline-data-authentication-failed", 2),
        ("0800000000", "offline-data-authentication-failed", 2),
        ("0400000000", "offline-data-authentication-failed", 2),
        # Byte 4 bit 1: XDA signature verification failed (EMV v4.4, issue #44).
        ("0000000100", "offline-data-authentication-failed", 5),
        ("1000000000", "card-on-exception-file", 2),
        ("0040000000", "application-expired", 3),
        ("0000800000", "cardholder-verification-failed", 4),
        ("0000200000", "pin-try-limit-exceeded", 4),
        ("0000000040", "issuer-authentication-failed", 6),
    ],
)
def test_each_flagged_tvr_bit_raises_its_flag(tvr, code, offset):
    body = explain_one("9505" + tvr)

    assert flag_codes_and_offsets(body) == [(code, offset)]


def test_unflagged_tvr_bits_raise_no_flag():
    # Byte 4 bit 8: over the floor limit, routine and not worth a Flag.
    assert explain_one("95050000008000")["flags"] == []


# Issue #44 decided that of the TVR bits new in EMV v4.4, only XDA signature
# verification failed raises a Flag, as the other offline data authentication
# failures (SDA, DDA, CDA) do. The others get a Note and no Flag.
@pytest.mark.parametrize(
    "tvr",
    [
        "0100000000",  # byte 1 bit 1: XDA selected
        "0002000000",  # byte 2 bit 2: biometric performed and successful
        "0001000000",  # byte 2 bit 1: biometric template format not supported
        "0000020000",  # byte 3 bit 2: biometric capture device not working
        "0000010000",  # byte 3 bit 1: biometric subtype entry bypassed
        "0000000400",  # byte 4 bit 3: Biometric Try Limit exceeded
        "0000000200",  # byte 4 bit 2: selected Biometric Type not supported
        "0000000004",  # byte 5 bit 3: CA ECC key missing
        "0000000002",  # byte 5 bit 2: ECC key recovery failed
    ],
)
def test_tvr_bits_new_in_v4_4_raise_no_flag_except_xda_failed(tvr):
    assert explain_one("9505" + tvr)["flags"] == []


def test_a_value_of_the_wrong_length_is_flagged_and_never_interpreted():
    # TVR is 5 bytes; this one has 4. The Flag points at its length byte.
    body = explain_one("5003414243" "950480000000")

    assert body["decode_tree"][1]["interpretation"] is None
    assert body["flags"] == [
        {
            "code": "value-length-wrong-for-format",
            "severity": "warning",
            "offset": 6,
            "note": FLAG_CATALOGUE["value-length-wrong-for-format"].note,
        }
    ]


PROPRIETARY_NOTE = (
    "This tag is not in the Tag Dictionary, so it is a Proprietary Tag: decoded "
    "structurally, with no meaning guessed for it."
)


def test_the_explanation_gives_a_note_per_flag_most_serious_first_and_per_data_object():
    # TVR (ODA not performed: info), CID (AAC: warning), a Proprietary Tag and a
    # masked Cardholder Name, in a Template, then 9000.
    body = client.post(
        "/explain",
        json={
            "hex": ("7713" "95058000000000" "9F270100" "DF0101AB" "5F200141")
            + "9000",
            "kind": "response",
        },
    ).json()

    assert [flag["code"] for flag in body["flags"]] == [
        "offline-data-authentication-not-performed",
        "cryptogram-aac-declined",
    ]
    assert body["explanation"]["flags"] == [
        {
            "code": "cryptogram-aac-declined",
            "note": FLAG_CATALOGUE["cryptogram-aac-declined"].note,
        },
        {
            "code": "offline-data-authentication-not-performed",
            "note": FLAG_CATALOGUE["offline-data-authentication-not-performed"].note,
        },
    ]
    assert body["explanation"]["data_objects"] == [
        {
            "tag": "77",
            "name": "Response Message Template Format 2",
            "note": (
                "A response Template whose value holds tagged Data Objects, each "
                "with its own tag and length."
            ),
            "meanings": [],
        },
        {
            "tag": "95",
            "name": "Terminal Verification Results",
            "note": (
                "The Terminal Verification Results: the terminal's record of every "
                "check that failed or needs attention during the transaction."
            ),
            "meanings": [
                "Byte 1 bit 8: Offline data authentication was not performed."
            ],
        },
        {
            "tag": "9F27",
            "name": "Cryptogram Information Data",
            "note": (
                "The Cryptogram Information Data: which type of cryptogram the card "
                "returned (approve offline, go online or decline) and whether "
                "advice is needed."
            ),
            "meanings": [
                (
                    "Cryptogram type: AAC (Application Authentication Cryptogram): "
                    "the card declined the transaction."
                ),
                "Advice: no advice required.",
                "Reason: no information given.",
            ],
        },
        {"tag": "DF01", "name": None, "note": PROPRIETARY_NOTE, "meanings": []},
        {
            "tag": "5F20",
            "name": "Cardholder Name",
            "note": (
                "The cardholder's name as held on the card. It is cardholder data, "
                "so its value is masked here."
            ),
            "meanings": [],
        },
    ]


def test_malformed_input_is_explained_up_to_the_failing_byte():
    body = explain_one("5003414243" "9F07051234")

    assert [item["tag"] for item in body["explanation"]["data_objects"]] == ["50"]
    assert body["explanation"]["flags"] == [
        {
            "code": "length-overruns-data",
            "note": FLAG_CATALOGUE["length-overruns-data"].note,
        }
    ]


# Full Explanations, written out by hand: the same input must always give exactly
# these (ADR-0009).
EXPLANATION_SNAPSHOTS = {
    "tlv-data": (
        "700B5F20034142439F07021234",
        "tlv",
        {
            "summary": (
                "TLV Data. "
                "Top-level Template: 70 (READ RECORD Response Message Template). "
                "3 Data Objects. No Flags."
            ),
            "flags": [],
            "data_objects": [
                {
                    "tag": "70",
                    "name": "READ RECORD Response Message Template",
                    "note": (
                        "The Template a card returns to a READ RECORD command, "
                        "holding the Data Objects stored in that record."
                    ),
                    "meanings": [],
                },
                {
                    "tag": "5F20",
                    "name": "Cardholder Name",
                    "note": (
                        "The cardholder's name as held on the card. It is "
                        "cardholder data, so its value is masked here."
                    ),
                    "meanings": [],
                },
                {
                    "tag": "9F07",
                    "name": "Application Usage Control",
                    "note": (
                        "The Application Usage Control: the issuer's limits on "
                        "where (domestic or international) and for which services "
                        "the card may be used."
                    ),
                    "meanings": [],
                },
            ],
        },
    ),
    "card-response": (
        ("770A82021980940408010100" "9000"),
        "response",
        {
            "summary": (
                "Card Response with Status Word 9000: "
                "Process completed: the command succeeded. "
                "Top-level Template: 77 (Response Message Template Format 2). "
                "3 Data Objects. No Flags."
            ),
            "flags": [],
            "data_objects": [
                {
                    "tag": "77",
                    "name": "Response Message Template Format 2",
                    "note": (
                        "A response Template whose value holds tagged Data "
                        "Objects, each with its own tag and length."
                    ),
                    "meanings": [],
                },
                {
                    "tag": "82",
                    "name": "Application Interchange Profile",
                    "note": (
                        "The Application Interchange Profile: which functions the "
                        "card supports in this application, such as offline data "
                        "authentication and cardholder verification."
                    ),
                    "meanings": [
                        "Byte 1 bit 5: Cardholder verification is supported.",
                        "Byte 1 bit 4: Terminal risk management is to be performed.",
                        "Byte 1 bit 1: CDA is supported.",
                        "Byte 2 bit 8: Set, but this bit's meaning is not in our list.",
                    ],
                },
                {
                    "tag": "94",
                    "name": "Application File Locator (AFL)",
                    "note": (
                        "The Application File Locator: which files and records on "
                        "the card the terminal must read, four bytes per file."
                    ),
                    "meanings": [],
                },
            ],
        },
    ),
    "malformed-input": (
        ("5003414243" "9F07051234"),
        "tlv",
        {
            "summary": (
                "TLV Data. No top-level Template. 1 Data Object. "
                "1 Flag; the most serious is length-overruns-data (error)."
            ),
            "flags": [
                {
                    "code": "length-overruns-data",
                    "note": (
                        "This Data Object's length says more value bytes follow "
                        "than the data holds, so the data was probably cut short "
                        "or the length byte is wrong. Decoding stops here, because "
                        "nothing after it can be trusted to line up."
                    ),
                }
            ],
            "data_objects": [
                {
                    "tag": "50",
                    "name": "Application Label",
                    "note": (
                        "A short name for the application, such as the scheme's "
                        "product name, that a terminal can show the cardholder."
                    ),
                    "meanings": [],
                },
            ],
        },
    ),
}


@pytest.mark.parametrize(
    ("hex_", "kind", "explanation"),
    EXPLANATION_SNAPSHOTS.values(),
    ids=EXPLANATION_SNAPSHOTS.keys(),
)
def test_the_same_input_always_gives_an_identical_explanation(hex_, kind, explanation):
    for _ in range(2):
        response = client.post("/explain", json={"hex": hex_, "kind": kind})

        assert response.status_code == 200
        assert response.json()["explanation"] == explanation


@pytest.mark.parametrize(
    ("hex_", "note"),
    [
        (
            "930100",
            (
                "The issuer's signature over the card's static data (the records "
                "marked for offline data authentication), which the terminal "
                "checks in Static Data Authentication (SDA)."
            ),
        ),
        (
            "9F140100",
            (
                "The issuer's preferred limit on consecutive offline transactions "
                "in a terminal that can go online; going past it is recorded in "
                "the Terminal Verification Results."
            ),
        ),
        (
            "9F1B0100",
            (
                "The terminal's floor limit for this application; a transaction "
                "above it is recorded in the Terminal Verification Results, and the "
                "action codes then decide whether it goes online."
            ),
        ),
        (
            "9F230100",
            (
                "The issuer's preferred limit on consecutive offline transactions "
                "in a terminal that cannot go online; going past it is recorded in "
                "the Terminal Verification Results."
            ),
        ),
    ],
    ids=[
        "93-signed-static-application-data", "9F14-lower-limit", "9F23-upper-limit",
        "9F1B-floor-limit",
    ],
)
def test_a_data_object_note_states_its_tag_as_emv_defines_it(hex_, note):
    [item] = explain_one(hex_)["explanation"]["data_objects"]

    assert item["note"] == note


def luhn_complete(prefix: str) -> str:
    """A test-only PAN: the prefix with its Luhn check digit appended."""
    total = 0
    for position, digit in enumerate(reversed(prefix)):
        n = int(digit) * (1 if position % 2 else 2)
        total += n - 9 if n > 9 else n
    return prefix + str(-total % 10)


# Generated, test-only cardholder data for Proprietary Template sweeps (ADR-0010).
TEST_PAN = luhn_complete("999912345678901")


def assert_no_digit_sequence_leaks(pan: str, response, caplog) -> None:
    for sequence in digit_sequences(pan):
        assert sequence not in response.text
        assert sequence not in caplog.text


def test_a_packed_pan_inside_a_known_child_of_a_proprietary_template_is_masked(
    caplog,
):
    caplog.set_level(logging.DEBUG)
    child = encode_data_object("9F10", "AB" + TEST_PAN + "FF")
    template_hex = encode_data_object("FF01", child)

    response = client.post("/explain", json={"hex": template_hex, "kind": "tlv"})

    assert response.status_code == 200
    template = response.json()["decode_tree"][0]
    node = template["children"][0]
    assert node["tag"] == "9F10"
    assert node["masked"] is True
    assert node["value"] == "X" * 20
    assert template["masked"] is False
    assert template["value"] == "9F100A" + "X" * 20
    assert_no_digit_sequence_leaks(TEST_PAN, response, caplog)


def in_groups_of_four(digits: str, separator: str) -> str:
    return separator.join(digits[i : i + 4] for i in range(0, len(digits), 4))


ASCII_PANS = {
    "plain": TEST_PAN,
    "dashes": in_groups_of_four(TEST_PAN, "-"),
    "spaces": in_groups_of_four(TEST_PAN, " "),
}


@pytest.mark.parametrize("text", ASCII_PANS.values(), ids=ASCII_PANS.keys())
def test_an_ascii_pan_in_a_proprietary_tag_is_masked(text, caplog):
    caplog.set_level(logging.DEBUG)
    value = ascii_hex(f"ID:{text};")

    response = client.post(
        "/explain", json={"hex": encode_data_object("DF01", value), "kind": "tlv"}
    )

    node = response.json()["decode_tree"][0]
    assert (node["tag"], node["masked"]) == ("DF01", True)
    assert node["value"] == "X" * len(value)
    assert_no_digit_sequence_leaks(TEST_PAN, response, caplog)


@pytest.mark.parametrize("text", ASCII_PANS.values(), ids=ASCII_PANS.keys())
def test_an_ascii_pan_inside_a_proprietary_template_is_masked(text, caplog):
    caplog.set_level(logging.DEBUG)
    # The PAN straddles two known children, so no single leaf holds it.
    half = len(text) // 2
    children = encode_data_object("9F10", ascii_hex(text[:half])) + encode_data_object(
        "50", ascii_hex(text[half:])
    )

    response = client.post(
        "/explain",
        json={"hex": encode_data_object("FF01", children), "kind": "tlv"},
    )

    template = response.json()["decode_tree"][0]
    assert [(c["tag"], c["masked"]) for c in template["children"]] == [
        ("9F10", True),
        ("50", True),
    ]
    assert "X" * 2 * half in template["value"]
    assert_no_digit_sequence_leaks(TEST_PAN, response, caplog)


def test_a_proprietary_template_inside_a_known_template_masks_its_subtree(caplog):
    caplog.set_level(logging.DEBUG)
    child = encode_data_object("9F10", "AB" + TEST_PAN + "FF")
    record = encode_data_object("70", encode_data_object("FF01", child))

    response = client.post("/explain", json={"hex": record, "kind": "tlv"})

    record_node = response.json()["decode_tree"][0]
    node = record_node["children"][0]["children"][0]
    assert (node["tag"], node["masked"]) == ("9F10", True)
    assert record_node["value"] == "FF010D" + "9F100A" + "X" * 20
    assert_no_digit_sequence_leaks(TEST_PAN, response, caplog)


def test_a_pan_in_the_undecoded_tail_of_a_proprietary_template_masks_its_children(
    caplog,
):
    caplog.set_level(logging.DEBUG)
    # DF02's length overruns the Template, so the PAN after it never decodes.
    children = encode_data_object("50", ascii_hex("VISA")) + "DF0230" + TEST_PAN
    template_hex = encode_data_object("FF01", children)

    response = client.post("/explain", json={"hex": template_hex, "kind": "tlv"})

    body = response.json()
    template = body["decode_tree"][0]
    node = template["children"][0]
    assert (node["tag"], node["masked"], node["value"]) == ("50", True, "X" * 8)
    assert [flag["code"] for flag in body["flags"]] == ["length-overruns-data"]
    assert_no_digit_sequence_leaks(TEST_PAN, response, caplog)


def test_a_proprietary_template_with_no_luhn_run_is_left_unmasked():
    # Chosen so no 12-19 digit window of the raw Template value is Luhn-valid.
    tvr = encode_data_object("95", "8000008000")
    iad = encode_data_object("9F10", "ABCD")

    body = explain_one(encode_data_object("FF01", tvr + iad))

    template = body["decode_tree"][0]
    assert [(c["tag"], c["masked"], c["value"]) for c in template["children"]] == [
        ("95", False, "8000008000"),
        ("9F10", False, "ABCD"),
    ]
    assert template["children"][0]["interpretation"] is not None
    assert [flag["code"] for flag in body["flags"]] == [
        "offline-data-authentication-not-performed"
    ]


def test_a_tvr_beside_a_pan_in_a_proprietary_template_loses_its_interpretation():
    tvr = encode_data_object("95", "8000000000")
    pan = encode_data_object("9F10", "AB" + TEST_PAN + "FF")

    body = explain_one(encode_data_object("FF01", tvr + pan))

    node = body["decode_tree"][0]["children"][0]
    assert (node["tag"], node["masked"], node["value"]) == ("95", True, "X" * 10)
    assert node["interpretation"] is None
    assert body["flags"] == []


def test_a_pan_masks_only_the_proprietary_template_that_holds_it():
    holding = encode_data_object("FF01", encode_data_object("9F10", TEST_PAN))
    # Chosen so no 12-19 digit window of FF02's raw value is Luhn-valid.
    clean = encode_data_object("FF02", encode_data_object("95", "8000008000"))

    body = explain_one(encode_data_object("70", holding + clean))

    _, clean_node = body["decode_tree"][0]["children"]
    tvr = clean_node["children"][0]
    assert (tvr["tag"], tvr["masked"], tvr["value"]) == ("95", False, "8000008000")
    assert tvr["interpretation"] is not None
    assert [flag["code"] for flag in body["flags"]] == [
        "offline-data-authentication-not-performed"
    ]


def test_structural_flags_still_fire_inside_a_masked_proprietary_template():
    # The TVR is 4 bytes, not 5: a structural Flag, whatever the masking.
    short_tvr = encode_data_object("95", "80000000")
    pan = encode_data_object("9F10", TEST_PAN)

    body = explain_one(encode_data_object("FF01", short_tvr + pan))

    assert body["decode_tree"][0]["children"][0]["masked"] is True
    assert [flag["code"] for flag in body["flags"]] == [
        "value-length-wrong-for-format"
    ]



def test_nesting_deeper_than_32_levels_is_malformed_input_and_still_explained():
    response = client.post(
        "/explain", json={"hex": "5003414243" + nested_hex(33), "kind": "tlv"}
    )

    assert response.status_code == 200
    body = response.json()
    # The Application Label is 5 bytes and each E0 header 2: 5 + 31 * 2 = 67.
    assert body["flags"] == [
        {
            "code": "nesting-too-deep",
            "severity": "error",
            "offset": 67,
            "note": FLAG_CATALOGUE["nesting-too-deep"].note,
        }
    ]
    node = body["decode_tree"][1]
    for _ in range(31):
        [node] = node["children"]
    assert (node["tag"], node["children"], node["value"]) == ("E0", [], "")
    assert body["explanation"]["flags"] == [
        {"code": "nesting-too-deep", "note": FLAG_CATALOGUE["nesting-too-deep"].note}
    ]
    assert body["explanation"]["summary"].endswith(
        "1 Flag; the most serious is nesting-too-deep (error)."
    )


def test_a_depth_32_template_holding_only_00_padding_returns_200_without_flags():
    response = client.post(
        "/explain", json={"hex": nested_hex(32, leaf="E10100"), "kind": "tlv"}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["flags"] == []
    node = body["decode_tree"][0]
    for _ in range(31):
        [node] = node["children"]
    assert (node["tag"], node["children"], node["value"]) == ("E1", [], "")


def test_several_hundred_levels_of_nesting_under_4_kib_return_200():
    hex_ = nested_hex(600)
    assert len(hex_) // 2 <= 4096

    response = client.post("/explain", json={"hex": hex_, "kind": "tlv"})

    assert response.status_code == 200
    assert [flag["code"] for flag in response.json()["flags"]] == ["nesting-too-deep"]


def test_the_response_to_the_deepest_allowed_4_kib_input_stays_bounded():
    # 31 Templates with 4-byte headers around a leaf at depth 32 whose 5-byte
    # header and value fill the rest of 4 KiB. Each Template's value repeats
    # its subtree, so each of the 4,096 bytes is shown at most once per level,
    # as 2 hex digits: 32 * 2 * 4096, plus room for the rest of the response.
    leaf_value_length = 4096 - 31 * 4 - 5
    hex_ = nested_hex(32, "DF0182" + f"{leaf_value_length:04X}" + "AB" * leaf_value_length)
    assert len(hex_) // 2 == 4096

    response = client.post("/explain", json={"hex": hex_, "kind": "tlv"})

    assert response.status_code == 200
    assert response.json()["flags"] == []
    assert len(response.content) < 32 * 2 * 4096 + 64 * 1024


MAX_BODY_BYTES = 65_536
PAN_DATA_OBJECT = "5A084761739001010119"


def body_of_size(size: int) -> bytes:
    """A JSON body of exactly `size` bytes whose hex is valid once its
    whitespace is ignored: a PAN Data Object padded with spaces."""
    template = '{"hex": "' + PAN_DATA_OBJECT + '%s", "kind": "tlv"}'
    padding = size - len(template % "")
    return (template % (" " * padding)).encode()


def chunks(body: bytes):
    """Streams the body, so it is sent with no Content-Length."""
    for start in range(0, len(body), 4096):
        yield body[start : start + 4096]


def post_body(body: bytes, streamed: bool):
    return client.post(
        "/explain",
        content=chunks(body) if streamed else body,
        headers={"Content-Type": "application/json"},
    )


@pytest.mark.parametrize("streamed", [False, True], ids=["content-length", "streamed"])
def test_a_body_of_exactly_64_kib_is_accepted(streamed):
    response = post_body(body_of_size(MAX_BODY_BYTES), streamed)

    assert response.status_code == 200
    assert response.json()["decode_tree"][0]["tag"] == "5A"


@pytest.mark.parametrize("streamed", [False, True], ids=["content-length", "streamed"])
def test_a_body_over_64_kib_is_refused_with_413_before_it_is_parsed(streamed):
    response = post_body(body_of_size(MAX_BODY_BYTES + 1), streamed)

    assert response.status_code == 413
    [detail] = response.json()["detail"]
    assert set(detail) == {"type", "loc", "msg"}
    assert detail["loc"] == ["body"]


@pytest.mark.parametrize("streamed", [False, True], ids=["content-length", "streamed"])
def test_a_413_never_echoes_or_logs_the_submitted_hex(streamed, caplog):
    caplog.set_level(logging.DEBUG)

    response = post_body(body_of_size(MAX_BODY_BYTES + 1), streamed)

    assert response.status_code == 413
    assert "4761739001010119" not in response.text
    assert "4761739001010119" not in caplog.text


def test_the_413_is_a_documented_response_of_explain():
    responses = client.get("/openapi.json").json()["paths"]["/explain"]["post"][
        "responses"
    ]

    assert "413" in responses

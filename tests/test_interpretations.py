import pytest

from emv_tlv_explainer.flag_catalogue import FLAG_CATALOGUE
from emv_tlv_explainer.interpretations import INTERPRETATIONS, interpret
from emv_tlv_explainer.tag_dictionary import TAG_DICTIONARY


def entries(spec: dict) -> list[dict]:
    """Every curated bit, bit group value or code entry of one tag's Interpretation."""
    found = list(spec.get("bits", {}).values()) + list(spec.get("codes", {}).values())
    for group in spec.get("bit_groups", []):
        found += group["values"].values()
    return found


def test_covers_exactly_the_curated_tags():
    assert set(INTERPRETATIONS) == {"95", "9B", "82", "9F34", "9F1A", "5F2A", "9F27"}


@pytest.mark.parametrize("tag", sorted(INTERPRETATIONS))
def test_every_tag_is_in_the_tag_dictionary_and_never_sensitive(tag):
    assert tag in TAG_DICTIONARY
    assert not TAG_DICTIONARY[tag].sensitive


@pytest.mark.parametrize("tag", sorted(INTERPRETATIONS))
def test_every_tag_has_a_public_source_a_length_and_notes(tag):
    spec = INTERPRETATIONS[tag]

    assert spec["source"].strip()
    assert spec["length"] > 0
    assert entries(spec)
    assert all(entry["note"].strip() for entry in entries(spec))


@pytest.mark.parametrize("tag", sorted(INTERPRETATIONS))
def test_every_flag_an_interpretation_raises_is_in_the_flag_catalogue(tag):
    for entry in entries(INTERPRETATIONS[tag]):
        if "flag" in entry:
            assert entry["flag"] in FLAG_CATALOGUE


# Each expected meaning was read by hand from the EMV v4.4 table named beside
# it (Book 3 or Book 4, October 2022), not derived from interpretations.json.
@pytest.mark.parametrize(
    ("tag", "value", "meaning"),
    [
        # Book 3 Annex C5 Table 46, p. 180: TVR byte 3 bit 3 is "Online CVM
        # captured" in v4.4 (v4.3 had "Online PIN entered").
        ("95", "0000040000", "Byte 3 bit 3: An online CVM was captured."),
        # Book 3 Annex C5 Table 46, p. 179: TVR byte 1 bit 7 is "SDA failed".
        ("95", "4000000000", "Byte 1 bit 7: Static Data Authentication (SDA) failed."),
        # Book 3 Annex C5 Table 46, p. 179: TVR byte 1 bit 1 is "XDA selected"
        # (new in v4.4, issue #44).
        (
            "95",
            "0100000000",
            "Byte 1 bit 1: Extended Data Authentication (XDA) was selected.",
        ),
        # Book 3 Annex C5 Table 46, p. 179: TVR byte 2 bits 2 and 1 are
        # "Biometric performed and successful" and "Biometric template format
        # not supported" (new in v4.4, issue #44).
        (
            "95",
            "0002000000",
            "Byte 2 bit 2: Biometric verification was performed and was successful.",
        ),
        ("95", "0001000000", "Byte 2 bit 1: The biometric template format is not supported."),
        # Book 3 Annex C5 Table 46, p. 180: TVR byte 3 bits 2 and 1 are
        # "Biometric required, capture device not working" and "Biometric
        # required, device present, subtype entry bypassed" (new in v4.4, issue #44).
        (
            "95",
            "0000020000",
            (
                "Byte 3 bit 2: Biometric verification was required, but the biometric "
                "capture device was not working."
            ),
        ),
        (
            "95",
            "0000010000",
            (
                "Byte 3 bit 1: Biometric verification was required and the capture "
                "device was present, but biometric subtype entry was bypassed."
            ),
        ),
        # Book 3 Annex C5 Table 46, p. 180: TVR byte 4 bits 3, 2 and 1 are
        # "Biometric Try Limit exceeded", "Selected Biometric Type not
        # supported" and "XDA signature verification failed" (new in v4.4, issue #44).
        ("95", "0000000400", "Byte 4 bit 3: The Biometric Try Limit was exceeded."),
        ("95", "0000000200", "Byte 4 bit 2: The selected Biometric Type is not supported."),
        (
            "95",
            "0000000100",
            "Byte 4 bit 1: Extended Data Authentication (XDA) signature verification failed.",
        ),
        # Book 3 Annex C5 Table 46, p. 181: TVR byte 5 bits 3 and 2 are "CA
        # ECC key missing" and "ECC key recovery failed" (new in v4.4, issue
        # #44).
        (
            "95",
            "0000000004",
            (
                "Byte 5 bit 3: The Certification Authority (CA) Elliptic Curve "
                "Cryptography (ECC) key was missing."
            ),
        ),
        ("95", "0000000002", "Byte 5 bit 2: Elliptic Curve Cryptography (ECC) key recovery failed."),
        # Book 3 Annex C1 Table 41, p. 173: AIP byte 1 bit 8 is "XDA supported"
        # (new in v4.4, issue #44).
        ("82", "8000", "Byte 1 bit 8: Extended Data Authentication (XDA) is supported."),
        # Book 3 Annex C1 Table 41, p. 173: AIP byte 1 bit 1 is "CDA supported".
        ("82", "0100", "Byte 1 bit 1: CDA is supported."),
        # Book 3 Annex C6 Table 47, p. 182: TSI byte 1 bit 3 is "Script
        # processing was performed".
        ("9B", "0400", "Byte 1 bit 3: Issuer script processing was performed."),
        # Book 3 6.5.5.4 Table 15, p. 59: CID b8-b7 = 10 is ARQC.
        (
            "9F27",
            "80",
            (
                "Cryptogram type: ARQC (Authorisation Request Cryptogram): the card "
                "asks to go online to the issuer for a decision."
            ),
        ),
        # Book 4 Annex A4 Table 33, p. 115: byte 1 '3F' if no CVM is performed.
        ("9F34", "3F0000", "CVM performed: no CVM performed."),
        # Book 3 Annex C3 Table 43, p. 175: CVM codes 000001 to 000101 are the
        # PIN methods: plaintext PIN verification performed by ICC (with or
        # without signature), enciphered PIN verified online, and enciphered
        # PIN verification performed by ICC (with or without signature). The
        # Note names the method only; byte 3 says how it went (issue #58).
        ("9F34", "010000", "CVM performed: plaintext PIN verification by the card."),
        ("9F34", "020000", "CVM performed: online enciphered PIN verification."),
        (
            "9F34",
            "030000",
            "CVM performed: plaintext PIN verification by the card, and signature (paper).",
        ),
        ("9F34", "040000", "CVM performed: enciphered PIN verification by the card."),
        (
            "9F34",
            "050000",
            "CVM performed: enciphered PIN verification by the card, and signature (paper).",
        ),
        # Book 3 Annex C3 Table 43, p. 175: CVM code 000110 is "Facial
        # biometric verified offline (by ICC)" (new in v4.4, issue #50),
        # named as a method rather than an outcome (issue #58).
        ("9F34", "060000", "CVM performed: offline facial biometric verification by the card."),
        # Book 3 Annex C3 Table 43, p. 175: CVM codes 000111 to 001111 are the
        # other biometric methods, each offline (by ICC) or online (new in
        # v4.4, issue #50; named as methods, issue #58).
        ("9F34", "070000", "CVM performed: online facial biometric verification."),
        ("9F34", "080000", "CVM performed: offline finger biometric verification by the card."),
        ("9F34", "090000", "CVM performed: online finger biometric verification."),
        ("9F34", "0A0000", "CVM performed: offline palm biometric verification by the card."),
        ("9F34", "0B0000", "CVM performed: online palm biometric verification."),
        ("9F34", "0C0000", "CVM performed: offline iris biometric verification by the card."),
        ("9F34", "0D0000", "CVM performed: online iris biometric verification."),
        ("9F34", "0E0000", "CVM performed: offline voice biometric verification by the card."),
        ("9F34", "0F0000", "CVM performed: online voice biometric verification."),
        # Book 3 Annex C3 Table 43, p. 176: 010000 to 011101 are still
        # reserved for future use in v4.4, so 10 stays unlisted (issue #50).
        ("9F34", "100000", "CVM performed: value 10 is not in our list."),
    ],
)
def test_meanings_match_the_v4_4_tables(tag, value, meaning):
    interpretation, _ = interpret(tag, value)

    assert meaning in interpretation.meanings


# Byte 1 names the method; byte 3 alone carries the outcome (Book 4 Annex A4
# Table 33, p. 115), so the method line must not change with the Result and
# must not claim a verification succeeded (issue #58).
@pytest.mark.parametrize("method", ["01", "06"])
def test_cvm_method_line_does_not_depend_on_the_result(method):
    failed, _ = interpret("9F34", f"{method}0301")
    successful, _ = interpret("9F34", f"{method}0302")

    assert failed.meanings[0] == successful.meanings[0]
    assert "verified" not in failed.meanings[0]
    assert failed.meanings[-1] != successful.meanings[-1]


BOOK_3 = "EMV Book 3 v4.4 (EMVCo, October 2022)"
BOOK_3_URL = "https://www.emvco.com/specifications/?post_id=80375"
BOOK_4 = "EMV Book 4 v4.4 (EMVCo, October 2022)"
BOOK_4_URL = "https://www.emvco.com/specifications/?post_id=80373"


# Each table and page was checked in the v4.4 PDFs (issue #35).
@pytest.mark.parametrize(
    ("tag", "source"),
    [
        (
            "95",
            f"{BOOK_3}, Annex C5 Terminal Verification Results, Table 46, pp. 179-181; {BOOK_3_URL}",
        ),
        (
            "9B",
            f"{BOOK_3}, Annex C6 Transaction Status Information, Table 47, p. 182; {BOOK_3_URL}",
        ),
        (
            "82",
            f"{BOOK_3}, Annex C1 Application Interchange Profile, Table 41, p. 173; {BOOK_3_URL}",
        ),
        (
            "9F27",
            (
                f"{BOOK_3}, 6.5.5.4 GENERATE AC Data Field Returned in the Response Message, "
                f"Table 15 Coding of Cryptogram Information Data, p. 59; {BOOK_3_URL}"
            ),
        ),
        (
            "9F34",
            (
                f"{BOOK_4}, Annex A4 CVM Results, Table 33, p. 115; 6.3.4.5 CVM Results, p. 49; {BOOK_4_URL}; "
                f"{BOOK_3}, Annex C3 Cardholder Verification Rule Format, Tables 43 and 44, "
                f"pp. 175-177; {BOOK_3_URL}"
            ),
        ),
    ],
)
def test_audited_interpretations_cite_edition_table_page_and_url(tag, source):
    assert INTERPRETATIONS[tag]["source"] == source

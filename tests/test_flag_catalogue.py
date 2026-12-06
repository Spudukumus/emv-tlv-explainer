import pytest
from nested_tlv import nested_hex

from emv_tlv_explainer.flag_catalogue import load_flag_catalogue
from emv_tlv_explainer.tlv import FlagCode, decode

FLAG_CATALOGUE = load_flag_catalogue()

SEVERITIES = {"error", "warning", "info"}

# One Malformed Input per structural failure the parser detects.
MALFORMED_INPUTS = {
    "length-overruns-data": "9F07051234",
    "truncated-tag": "9F",
    "truncated-length": "9F07",
    "bad-long-form-length": "9F07801234",
    # A Data Object at depth 33, inside 32 Templates.
    "nesting-too-deep": nested_hex(33, leaf="9F0700"),
}


def test_the_catalogue_holds_exactly_the_flag_codes_the_parser_can_raise():
    assert set(FLAG_CATALOGUE) == set(FlagCode)


@pytest.mark.parametrize(("code", "hex_"), MALFORMED_INPUTS.items())
def test_every_flag_the_parser_raises_is_in_the_catalogue(code, hex_):
    [flag] = decode(bytes.fromhex(hex_)).flags

    assert flag.code == code
    assert flag.code in FLAG_CATALOGUE


@pytest.mark.parametrize("code", sorted(FLAG_CATALOGUE))
def test_every_entry_has_a_severity_a_note_and_a_public_source(code):
    entry = FLAG_CATALOGUE[code]

    assert entry.severity in SEVERITIES
    assert entry.note.strip()
    assert entry.source.strip()

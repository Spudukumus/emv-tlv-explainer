import pytest

from emv_tlv_explainer.flag_catalogue import FLAG_CATALOGUE
from emv_tlv_explainer.interpretations import INTERPRETATIONS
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

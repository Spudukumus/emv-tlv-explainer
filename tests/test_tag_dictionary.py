import pytest

from emv_tlv_explainer.tag_dictionary import load_tag_dictionary

TAG_DICTIONARY = load_tag_dictionary()

# The data element format codes EMV Book 3 uses in its Data Elements Dictionary,
# plus "payment-system-defined" for an element whose format Book 3 leaves to the
# payment systems ("As defined by the Payment Systems").
FORMATS = {"a", "an", "ans", "b", "cn", "n", "var.", "payment-system-defined"}


@pytest.mark.parametrize("tag", sorted(TAG_DICTIONARY))
def test_every_entry_has_a_public_source(tag):
    assert TAG_DICTIONARY[tag].source.strip()


def test_exactly_the_sensitive_tags_are_marked_sensitive():
    sensitive = {tag for tag, entry in TAG_DICTIONARY.items() if entry.sensitive}

    assert sensitive == {
        "5A", "56", "57", "5F20", "5F24", "5F25", "5F30", "9F0B", "9F1F", "9F20",
        "9F6B",
    }  # fmt: skip


@pytest.mark.parametrize("tag", sorted(TAG_DICTIONARY))
def test_every_entry_has_a_note_with_a_public_source(tag):
    entry = TAG_DICTIONARY[tag]

    assert entry.note.strip()
    assert entry.note_source.strip()


@pytest.mark.parametrize("tag", sorted(TAG_DICTIONARY))
def test_every_entry_has_a_name_and_an_emv_format(tag):
    entry = TAG_DICTIONARY[tag]

    assert entry.name.strip()
    assert entry.format in FORMATS


@pytest.mark.parametrize(
    ("tag", "name"),
    [
        ("82", "Application Interchange Profile"),
        ("95", "Terminal Verification Results"),
        ("9F26", "Application Cryptogram"),
        ("9F36", "Application Transaction Counter (ATC)"),
        ("5F2A", "Transaction Currency Code"),
        ("9F24", "Payment Account Reference (PAR)"),
        ("9F19", "Token Requestor ID"),
        ("9F6B", "Track 2 Data"),
        ("9F5A", "Application Program Identifier (Program ID)"),
    ],
)
def test_covers_emv_book_3_and_public_scheme_tags(tag, name):
    assert TAG_DICTIONARY[tag].name == name


@pytest.mark.parametrize(
    "tag", ["9F5D", "9F66", "9F69", "9F6C", "9F6D", "9F6E", "9F7C", "9F7E"]
)
def test_leaves_out_tags_whose_meaning_differs_between_kernels(tag):
    # One tag, two public meanings (e.g. EMV Books C-2, C-3 and C-4): naming
    # either would be a guess, so these decode as Proprietary Tags (ADR-0003).
    assert tag not in TAG_DICTIONARY


BOOK_3_URL = "https://www.emvco.com/specifications/?post_id=80375"


# The page of EMV Book 3 v4.4 (October 2022), Annex A1 Table 37, where each
# audited tag's row was checked (issue #35), and the format that row gives.
AUDITED_ENTRIES = [
    ("61", 139, "b"), ("82", 137, "b"), ("89", 139, "payment-system-defined"),
    ("93", 156, "b"), ("95", 157, "b"), ("9B", 160, "b"), ("9F14", 151, "b"),
    ("9F1B", 157, "b"), ("9F23", 161, "b"), ("9F27", 144, "b"), ("9F34", 143, "b"),
]  # fmt: skip


@pytest.mark.parametrize(
    ("tag", "format_"), [(tag, format_) for tag, _, format_ in AUDITED_ENTRIES]
)
def test_audited_entries_have_the_v4_4_format(tag, format_):
    assert TAG_DICTIONARY[tag].format == format_


@pytest.mark.parametrize(("tag", "page", "format_"), AUDITED_ENTRIES)
def test_audited_entries_cite_edition_table_page_and_url(tag, page, format_):
    entry = TAG_DICTIONARY[tag]
    citation = (
        "EMV Book 3 v4.4 (EMVCo, October 2022), Annex A1 Data Elements by Name, "
        f"Table 37 Data Elements Dictionary, p. {page}"
    )

    for source in (entry.source, entry.note_source):
        assert source.startswith(citation)
        assert source.endswith(BOOK_3_URL)
        # Every part cited before the URL names its page.
        for part in source.removesuffix(BOOK_3_URL).rstrip("; ").split("; "):
            assert " p. " in f" {part}" or " pp. " in f" {part}", part

import pytest

from emv_tlv_explainer.status_word_list import STATUS_WORD_LIST, look_up_status_word


@pytest.mark.parametrize(
    ("status_word", "note"),
    [
        ("9000", "Process completed: the command succeeded."),
        ("6A82", "File or application not found."),
        (
            "6985",
            (
                "Conditions of use not satisfied: the card refused the command "
                "in its current state."
            ),
        ),
    ],
)
def test_looks_up_an_exact_status_word(status_word, note):
    assert look_up_status_word(status_word).note == note


@pytest.mark.parametrize(
    ("status_word", "note"),
    [
        (
            "6C1A",
            (
                "Wrong length Le: send the command again with Le set to SW2 "
                "(the exact number of bytes available)."
            ),
        ),
        (
            "6110",
            (
                "Process completed, and SW2 more bytes are waiting: fetch them "
                "with GET RESPONSE."
            ),
        ),
        (
            "63C2",
            (
                "Authentication failed, and SW2's low digit is a counter; "
                "after a VERIFY it is the number of PIN tries left."
            ),
        ),
    ],
)
def test_looks_up_a_status_word_by_its_pattern(status_word, note):
    assert look_up_status_word(status_word).note == note


def test_an_exact_status_word_wins_over_a_pattern():
    # 6300 is its own entry, though 63Cx is a pattern in the same 63 family.
    assert look_up_status_word("6300").note == "Authentication failed."


def test_a_status_word_not_in_the_list_has_no_entry():
    assert look_up_status_word("6F01") is None


@pytest.mark.parametrize("status_word", sorted(STATUS_WORD_LIST))
def test_every_entry_has_a_note_and_a_public_source(status_word):
    entry = STATUS_WORD_LIST[status_word]

    assert entry.note.strip()
    assert entry.source.strip()

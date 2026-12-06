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
                "Wrong length Le: on a T=0 link the terminal sends the command "
                "again with Le set to SW2, the exact number of bytes available. "
                "This is a transport step the terminal handles, not the "
                "command's final outcome."
            ),
        ),
        (
            "6110",
            (
                "SW2 more response bytes are waiting: on a T=0 link the "
                "terminal fetches them with GET RESPONSE. This is a transport "
                "step the terminal handles, not the command's final outcome."
            ),
        ),
        (
            "63C2",
            (
                "Counter in SW2's low digit (for example, after VERIFY it is "
                "the number of PIN tries left)."
            ),
        ),
    ],
)
def test_looks_up_a_status_word_by_its_pattern(status_word, note):
    assert look_up_status_word(status_word).note == note


@pytest.mark.parametrize(
    ("status_word", "note"),
    [
        (
            "6100",
            (
                "256 more response bytes are waiting (SW2 00 means 256): on a "
                "T=0 link the terminal fetches them with GET RESPONSE. This is "
                "a transport step the terminal handles, not the command's "
                "final outcome."
            ),
        ),
        (
            "6C00",
            (
                "Wrong length Le: on a T=0 link the terminal sends the command "
                "again with Le set to 00, which means 256, the exact number of "
                "bytes available. This is a transport step the terminal "
                "handles, not the command's final outcome."
            ),
        ),
    ],
)
def test_an_exact_status_word_wins_over_a_pattern_it_matches(status_word, note):
    # 6100 also matches 61xx, and 6C00 matches 6Cxx.
    assert look_up_status_word(status_word).note == note


def test_a_status_word_not_in_the_list_has_no_entry():
    assert look_up_status_word("6F01") is None


@pytest.mark.parametrize("status_word", sorted(STATUS_WORD_LIST))
def test_every_entry_has_a_note_and_a_public_source(status_word):
    entry = STATUS_WORD_LIST[status_word]

    assert entry.note.strip()
    assert entry.source.strip()

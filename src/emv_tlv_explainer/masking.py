"""Which Data Objects hold cardholder data and must be masked (ADR-0001, ADR-0008)."""

import re

from emv_tlv_explainer.tag_dictionary import TAG_DICTIONARY

# ISO/IEC 7812 PANs run from 12 to 19 digits.
PAN_LENGTHS = range(12, 20)


def is_sensitive(tag: str, value: str) -> bool:
    """A Sensitive Tag, or a Proprietary Tag whose hex value holds a Luhn-valid
    digit run, as packed digits or ASCII.

    For a Proprietary Template, pass its whole raw value: if it holds such a run,
    every Data Object inside it is masked (ADR-0010).
    """
    entry = TAG_DICTIONARY.get(tag)
    if entry is None:
        return contains_luhn_valid_digit_run(value)
    return entry.sensitive


def mask(value: str) -> str:
    """The masked display of a hex value: same length, every digit an X."""
    return "X" * len(value)


PACKED_DIGIT_RUN = re.compile(r"[0-9]+")
# In ASCII, a single space or "-" between two digits continues the run.
ASCII_SEPARATOR = re.compile(r"[ -]")
ASCII_DIGIT_RUN = re.compile(rf"[0-9](?:{ASCII_SEPARATOR.pattern}?[0-9])*")


def contains_luhn_valid_digit_run(value: str) -> bool:
    """Whether the hex value holds a Luhn-valid run of PAN length, read either
    as packed digits or as ASCII digit characters."""
    ascii_text = bytes.fromhex(value).decode("latin-1")
    ascii_runs = [
        ASCII_SEPARATOR.sub("", run) for run in ASCII_DIGIT_RUN.findall(ascii_text)
    ]
    for run in PACKED_DIGIT_RUN.findall(value) + ascii_runs:
        for length in PAN_LENGTHS:
            for start in range(len(run) - length + 1):
                if luhn_valid(run[start : start + length]):
                    return True
    return False


def luhn_valid(digits: str) -> bool:
    total = 0
    for position, digit in enumerate(reversed(digits)):
        n = int(digit)
        if position % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0

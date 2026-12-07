import pytest
from nested_tlv import nested_hex

from emv_tlv_explainer.tlv import DataObject, Flag, decode, decode_card_response


def test_decodes_a_single_primitive_data_object():
    tree = decode(bytes.fromhex("4F07A0000000031010")).tree

    assert tree == [
        DataObject(tag="4F", length=7, value="A0000000031010", children=[])
    ]


def test_decodes_consecutive_data_objects_with_multi_byte_tags():
    tree = decode(bytes.fromhex("5003414243" "9F07021234")).tree

    assert tree == [
        DataObject(tag="50", length=3, value="414243", children=[]),
        DataObject(tag="9F07", length=2, value="1234", children=[]),
    ]


def test_decodes_long_form_lengths():
    value_200 = "AB" * 200
    value_300 = "CD" * 300

    tree = decode(bytes.fromhex("DF0181C8" + value_200 + "DF0282012C" + value_300)).tree

    assert tree == [
        DataObject(tag="DF01", length=200, value=value_200, children=[]),
        DataObject(tag="DF02", length=300, value=value_300, children=[]),
    ]


def test_decodes_templates_recursively():
    tree = decode(bytes.fromhex("700C" "5003414243" "A505" "9F07021234")).tree

    assert tree == [
        DataObject(
            tag="70",
            length=12,
            value="5003414243A5059F07021234",
            children=[
                DataObject(tag="50", length=3, value="414243", children=[]),
                DataObject(
                    tag="A5",
                    length=5,
                    value="9F07021234",
                    children=[
                        DataObject(tag="9F07", length=2, value="1234", children=[])
                    ],
                ),
            ],
        )
    ]


def test_decodes_a_three_byte_tag():
    tree = decode(bytes.fromhex("DF810102ABCD")).tree

    assert tree == [DataObject(tag="DF8101", length=2, value="ABCD", children=[])]


def test_masks_a_sensitive_tag_without_being_asked():
    tree = decode(bytes.fromhex("5A084761739001010119")).tree

    assert tree == [
        DataObject(
            tag="5A", length=8, value="XXXXXXXXXXXXXXXX", children=[], masked=True
        )
    ]


def test_masks_a_proprietary_tag_hiding_a_luhn_valid_digit_run():
    tree = decode(bytes.fromhex("DF010AAB4761739001010119FF")).tree

    assert tree == [
        DataObject(tag="DF01", length=10, value="X" * 20, children=[], masked=True)
    ]


def test_a_length_overrunning_the_data_stops_decoding_with_a_flag():
    # 9F07 claims 5 value bytes; only 2 follow. Its length byte is at offset 7.
    decoded = decode(bytes.fromhex("5003414243" "9F07051234"))

    assert decoded.tree == [APPLICATION_LABEL]
    assert decoded.flags == [Flag(code="length-overruns-data", offset=7)]


def test_a_failure_inside_a_template_stops_all_decoding_and_hides_undecoded_bytes():
    # 5A claims 16 value bytes inside a 10-byte Template; its length byte is at
    # offset 3. The 9F07 after the Template is past the failure, so not decoded.
    decoded = decode(bytes.fromhex("700A" "5A10" "4761739001010119" "9F07021234"))

    assert decoded.tree == [
        DataObject(tag="70", length=10, value="", children=[])
    ]
    assert decoded.flags == [Flag(code="length-overruns-data", offset=3)]


# The well-formed Data Object (50 03 414243) each Malformed Input starts with.
APPLICATION_LABEL = DataObject(tag="50", length=3, value="414243", children=[])


@pytest.mark.parametrize(
    "hex_",
    [("5003414243" "9F"), ("5003414243" "DF81")],
    ids=["second-byte-missing", "third-byte-missing"],
)
def test_a_truncated_tag_stops_decoding_with_a_flag_at_the_tag(hex_):
    decoded = decode(bytes.fromhex(hex_))

    assert decoded.tree == [APPLICATION_LABEL]
    assert decoded.flags == [Flag(code="truncated-tag", offset=5)]


@pytest.mark.parametrize(
    "hex_",
    [("5003414243" "9F07"), ("5003414243" "9F078201")],
    ids=["no-length-byte", "long-form-bytes-missing"],
)
def test_a_truncated_length_stops_decoding_with_a_flag_at_the_length(hex_):
    decoded = decode(bytes.fromhex(hex_))

    assert decoded.tree == [APPLICATION_LABEL]
    assert decoded.flags == [Flag(code="truncated-length", offset=7)]


@pytest.mark.parametrize(
    "hex_",
    [("5003414243" "9F0780" "1234"), ("5003414243" "9F0783000002" "1234")],
    ids=["indefinite-form", "three-subsequent-length-bytes"],
)
def test_a_bad_long_form_length_stops_decoding_with_a_flag_at_the_length(hex_):
    # EMV Book 3 Annex B allows at most 2 subsequent length bytes, and no
    # indefinite form.
    decoded = decode(bytes.fromhex(hex_))

    assert decoded.tree == [APPLICATION_LABEL]
    assert decoded.flags == [Flag(code="bad-long-form-length", offset=7)]



def depth(tree: list[DataObject]) -> int:
    return max((1 + depth(node.children) for node in tree), default=0)


def deepest_in_chain(tree: list[DataObject]) -> DataObject:
    [node] = tree
    while node.children:
        [node] = node.children
    return node


def test_nesting_of_exactly_32_levels_decodes_cleanly():
    decoded = decode(bytes.fromhex(nested_hex(32)))

    assert decoded.flags == []
    assert depth(decoded.tree) == 32


def test_nesting_of_33_levels_stops_at_the_template_holding_depth_33():
    # The Application Label is 5 bytes and each E0 header 2, so the 32nd
    # Template's tag byte sits at 5 + 31 * 2 = 67.
    decoded = decode(bytes.fromhex("5003414243" + nested_hex(33)))

    assert decoded.flags == [Flag(code="nesting-too-deep", offset=67)]
    assert decoded.tree[0] == APPLICATION_LABEL
    assert depth(decoded.tree) == 32
    node = deepest_in_chain(decoded.tree[1:])
    assert (node.tag, node.children, node.value) == ("E0", [], "")


def test_several_hundred_levels_of_nesting_stop_at_depth_32_without_failing():
    hex_ = nested_hex(600)
    assert len(hex_) // 2 <= 4096

    decoded = decode(bytes.fromhex(hex_))

    assert [flag.code for flag in decoded.flags] == ["nesting-too-deep"]
    assert depth(decoded.tree) == 32


@pytest.mark.parametrize(
    "template", ["E100", "E10100", "E103000000"], ids=["empty", "one-00", "three-00s"]
)
def test_a_depth_32_template_holding_only_00_padding_decodes_without_a_flag(template):
    decoded = decode(bytes.fromhex(nested_hex(32, leaf=template)))

    assert decoded.flags == []
    assert depth(decoded.tree) == 32
    node = deepest_in_chain(decoded.tree)
    assert (node.tag, node.children, node.value) == ("E1", [], "")


@pytest.mark.parametrize(
    "template", ["E1035A0100", "E104005A0100"], ids=["child", "00-then-child"]
)
def test_a_depth_32_template_holding_a_data_object_still_stops_decoding(template):
    # Each E0 header is 2 bytes, so the depth-32 Template's tag sits at 31 * 2 = 62.
    decoded = decode(bytes.fromhex(nested_hex(32, leaf=template)))

    assert decoded.flags == [Flag(code="nesting-too-deep", offset=62)]
    node = deepest_in_chain(decoded.tree)
    assert (node.tag, node.children, node.value) == ("E1", [], "")


def test_00_padding_around_a_data_object_is_skipped():
    decoded = decode(bytes.fromhex("00" "500141" "00"))

    assert decoded.tree == [DataObject(tag="50", length=1, value="41", children=[])]
    assert decoded.flags == []


def test_00_padding_between_data_objects_and_inside_a_template_is_skipped():
    # The Template's 11 value bytes hold 3 padding bytes, left out of its value.
    decoded = decode(
        bytes.fromhex("0000" "700B" "00" "500141" "00" "9F07021234" "00" "00" "500142")
    )

    assert decoded.tree == [
        DataObject(
            tag="70",
            length=11,
            value="5001419F07021234",
            children=[
                DataObject(tag="50", length=1, value="41", children=[]),
                DataObject(tag="9F07", length=2, value="1234", children=[]),
            ],
        ),
        DataObject(tag="50", length=1, value="42", children=[]),
    ]
    assert decoded.flags == []


def test_a_00_byte_inside_a_primitive_value_is_kept():
    tree = decode(bytes.fromhex("9F0703000100")).tree

    assert tree == [DataObject(tag="9F07", length=3, value="000100", children=[])]


def test_a_malformed_field_after_padding_flags_its_absolute_offset():
    # Inside the Template, 9F07 claims 5 value bytes; its length byte is at offset 7.
    decoded = decode(bytes.fromhex("00" "7007" "0000" "9F07051234"))

    assert decoded.tree == [DataObject(tag="70", length=7, value="", children=[])]
    assert decoded.flags == [Flag(code="length-overruns-data", offset=7)]


def test_input_of_only_padding_decodes_to_an_empty_tree():
    decoded = decode(bytes.fromhex("000000"))

    assert decoded.tree == []
    assert decoded.flags == []


def test_padding_before_a_card_response_status_word_leaves_it_intact():
    decoded = decode_card_response(bytes.fromhex("500141" "00" "9000"))

    assert decoded.tree == [DataObject(tag="50", length=1, value="41", children=[])]
    assert decoded.status_word == "9000"
    assert decoded.flags == []

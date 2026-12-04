from emv_tlv_explainer.tlv import DataObject, decode


def test_decodes_a_single_primitive_data_object():
    tree = decode(bytes.fromhex("4F07A0000000031010"))

    assert tree == [
        DataObject(tag="4F", length=7, value="A0000000031010", children=[])
    ]


def test_decodes_consecutive_data_objects_with_multi_byte_tags():
    tree = decode(bytes.fromhex("5003414243" "9F07021234"))

    assert tree == [
        DataObject(tag="50", length=3, value="414243", children=[]),
        DataObject(tag="9F07", length=2, value="1234", children=[]),
    ]


def test_decodes_long_form_lengths():
    value_200 = "AB" * 200
    value_300 = "CD" * 300

    tree = decode(bytes.fromhex("DF0181C8" + value_200 + "DF0282012C" + value_300))

    assert tree == [
        DataObject(tag="DF01", length=200, value=value_200, children=[]),
        DataObject(tag="DF02", length=300, value=value_300, children=[]),
    ]


def test_decodes_templates_recursively():
    tree = decode(bytes.fromhex("700C" "5003414243" "A505" "9F07021234"))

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
    tree = decode(bytes.fromhex("DF810102ABCD"))

    assert tree == [DataObject(tag="DF8101", length=2, value="ABCD", children=[])]


def test_masks_a_sensitive_tag_without_being_asked():
    tree = decode(bytes.fromhex("5A084761739001010119"))

    assert tree == [
        DataObject(
            tag="5A", length=8, value="XXXXXXXXXXXXXXXX", children=[], masked=True
        )
    ]


def test_masks_a_proprietary_tag_hiding_a_luhn_valid_digit_run():
    tree = decode(bytes.fromhex("DF010AAB4761739001010119FF"))

    assert tree == [
        DataObject(tag="DF01", length=10, value="X" * 20, children=[], masked=True)
    ]

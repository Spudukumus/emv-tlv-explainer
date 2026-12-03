import importlib


def test_package_is_importable():
    module = importlib.import_module("emv_tlv_explainer")

    assert module.__name__ == "emv_tlv_explainer"

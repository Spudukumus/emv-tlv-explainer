import json
from html.parser import HTMLParser

from fastapi.testclient import TestClient

from emv_tlv_explainer.app import app

client = TestClient(app)


class PageParser(HTMLParser):
    """Collects each element's attributes by id, labels' targets and the examples."""

    def __init__(self):
        super().__init__()
        self.by_id: dict[str, tuple[str, dict]] = {}
        self.label_targets: set[str] = set()
        self.options: list[str] = []
        self._in_examples = False
        self.examples_json = ""

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.by_id[attributes["id"]] = (tag, attributes)
        if tag == "label" and "for" in attributes:
            self.label_targets.add(attributes["for"])
        if tag == "option":
            self.options.append(attributes.get("value"))
        if tag == "script" and attributes.get("id") == "examples":
            self._in_examples = True

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_examples = False

    def handle_data(self, data):
        if self._in_examples:
            self.examples_json += data


def parsed_page() -> PageParser:
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    parser = PageParser()
    parser.feed(response.text)
    return parser


def test_the_page_has_a_labelled_hex_input_kind_selector_and_submit():
    page = parsed_page()

    assert page.by_id["hex"][0] == "textarea"
    assert page.by_id["kind"][0] == "select"
    assert {"hex", "kind"} <= page.label_targets
    assert set(page.options) == {"tlv", "response"}
    tag, attributes = page.by_id["submit"]
    assert tag == "button" and attributes.get("type") == "submit"


def test_the_page_announces_only_the_summary_and_shows_the_full_results():
    page = parsed_page()

    assert page.by_id["summary"][1].get("aria-live") == "polite"
    assert "aria-live" not in page.by_id["explanation"][1]
    assert "decode-tree" in page.by_id


def test_every_example_on_the_page_is_explained_by_the_service():
    examples = json.loads(parsed_page().examples_json)

    assert len(examples) >= 3
    assert {example["kind"] for example in examples} == {"tlv", "response"}
    for example in examples:
        assert example["label"]
        response = client.post(
            "/explain", json={"hex": example["hex"], "kind": example["kind"]}
        )
        assert response.status_code == 200, example
        errors = [f["code"] for f in response.json()["flags"] if f["severity"] == "error"]
        if example.get("malformed"):
            assert errors, example
        else:
            assert errors == [], example

// Runs the demo page's real inline script under jsdom, with /explain answers
// whose completion order each test controls (#36, #46, #52).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { JSDOM } from "jsdom";

const pageHtml = readFileSync(
  new URL("../../src/emv_tlv_explainer/page.html", import.meta.url),
  "utf8",
);

// Each /explain request stays pending until the test settles it.
// requestSubmit() ignores the disabled Explain button, so a test can overlap
// two submissions; the page guards against that anyway, as defence in depth.
function openPage() {
  const requests = [];
  const dom = new JSDOM(pageHtml, {
    runScripts: "dangerously",
    beforeParse(window) {
      window.fetch = () =>
        new Promise((resolve, reject) => {
          requests.push({ resolve, reject });
        });
    },
  });
  const document = dom.window.document;
  const byId = (id) => document.getElementById(id);

  return {
    byId,
    submit(hex) {
      byId("hex").value = hex;
      byId("explain-form").requestSubmit();
      return requests.at(-1);
    },
  };
}

function explainedAnswer(summary) {
  return {
    ok: true,
    status: 200,
    json: async () => ({
      explanation: { summary, flags: [], data_objects: [] },
      flags: [],
      status_word: null,
      decode_tree: [],
    }),
  };
}

// One macrotask: every queued microtask (json(), then, catch, finally) runs first.
async function settled() {
  await new Promise((resolve) => setTimeout(resolve, 0));
}

test("the newer submission's summary stays when the older answer arrives last", async () => {
  const page = openPage();
  const older = page.submit("5A084761739001010119");
  const newer = page.submit("6A82");

  newer.resolve(explainedAnswer("Newer summary."));
  await settled();
  older.resolve(explainedAnswer("Older summary."));
  await settled();

  assert.equal(page.byId("summary").textContent, "Explained. Newer summary.");
  assert.equal(page.byId("explanation").textContent, "Newer summary.");
});

test("an older failure does not overwrite the newer submission's result", async () => {
  const page = openPage();
  const older = page.submit("5A084761739001010119");
  const newer = page.submit("6A82");

  newer.resolve(explainedAnswer("Newer summary."));
  await settled();
  older.reject(new TypeError("Failed to fetch"));
  await settled();

  assert.equal(page.byId("error").hidden, true);
  assert.equal(page.byId("results").hidden, false);
  assert.equal(page.byId("summary").textContent, "Explained. Newer summary.");
});

test("an older success does not overwrite the newer submission's failure", async () => {
  const page = openPage();
  const older = page.submit("5A084761739001010119");
  const newer = page.submit("ABC");

  newer.resolve({
    ok: false,
    status: 422,
    json: async () => ({ detail: [{ msg: "Value error, hex has an odd number of digits" }] }),
  });
  await settled();
  older.resolve(explainedAnswer("Older summary."));
  await settled();

  assert.equal(page.byId("error").hidden, false);
  assert.equal(
    page.byId("error").textContent,
    "This input can't be decoded: hex has an odd number of digits.",
  );
  assert.equal(page.byId("results").hidden, true);
  assert.equal(page.byId("summary").textContent, "");
});

test("Explain and the examples stay disabled until the latest submission settles, inputs never", async () => {
  const page = openPage();
  const exampleButton = page.byId("example-buttons").querySelector("button");
  const controls = () => ({
    explain: page.byId("submit").matches(":disabled"),
    example: exampleButton.matches(":disabled"),
    hex: page.byId("hex").matches(":disabled"),
    kind: page.byId("kind").matches(":disabled"),
  });
  const pending = { explain: true, example: true, hex: false, kind: false };

  const older = page.submit("5A084761739001010119");
  assert.deepEqual(controls(), pending);
  const newer = page.submit("6A82");
  assert.deepEqual(controls(), pending);

  older.resolve(explainedAnswer("Older summary."));
  await settled();
  assert.deepEqual(controls(), pending);
  assert.equal(page.byId("submit").textContent, "Explaining…");

  newer.resolve(explainedAnswer("Newer summary."));
  await settled();
  assert.deepEqual(controls(), { explain: false, example: false, hex: false, kind: false });
  assert.equal(page.byId("submit").textContent, "Explain");
});

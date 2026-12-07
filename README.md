# emv-tlv-explainer

Decode EMV chip-card data (TLV Data and Card Responses) and get a plain-English explanation of what it means.

A Python (FastAPI) service that decodes EMV data against a curated, source-attributed tag dictionary, flags anything unusual, and explains the result in plain English from curated notes. Decoding and explanations are fully deterministic, with no AI model at runtime, so the demo is free to run and gives the same answer every time. Deployed to Azure.

Built AI-native, in the open: the spec, decision records, issues and pull requests are all here, made with Claude Code.

> Uses public EMV specification data and synthetic test data only. No real card, cardholder or issuer data.

**Live:** https://emv-tlv-explainer.salmondune-3eeca87f.swedencentral.azurecontainerapps.io

Status: complete. All planned issues are closed and the app is deployed.

## Using it

Open the [live app](https://emv-tlv-explainer.salmondune-3eeca87f.swedencentral.azurecontainerapps.io) in a browser: paste hex, pick the Kind, and read the Decode Tree and Explanation, or load one of the synthetic examples. The API is described [below](#api).

## API

`POST /explain` takes `{"hex": "...", "kind": "tlv" | "response"}`. The full request and response schemas are published at `/openapi.json` (and browsable at `/docs`).

- **200**: `explanation` (`summary`, a Note per Flag, a Note per Data Object), `decode_tree`, `flags` and `status_word` (`null` for TLV Data).
- **422**: Rejected Input (empty, non-hex, an odd number of hex digits, over 4 KiB decoded, or a Card Response shorter than its Status Word). The `detail` items carry only `type`, `loc` and `msg` and never echo the input.
- **413**: the request body is over 64 KiB (ADR-0011). It has the same `detail` shape.

Things a client should know:

- **Check `flags`, not just the status code.** Malformed Input still gets a 200, with a partial Decode Tree and a structural Flag (ADR-0007). Every `error` Flag is structural, so the input decoded in full only when no Flag has severity `error`.
- **`length` is the length as encoded in the input; don't compute it from `value`.** A Template's `value` shows its decoded children (masked where needed) and leaves out `00` padding and any bytes that were not decoded, so it can be shorter than `length` bytes.
- **Flag `code` values are stable identifiers.** Match on `code`, not on `note`, whose wording may change.
- **`summary` moved.** The top-level `summary` field was removed (#25). It is now `explanation.summary`.

The app scales to zero when idle, so the first visit after a quiet spell takes about 20 seconds while it starts; after that it responds straight away.

## Running the tests

The service is tested with pytest:

```sh
python -m pip install -e ".[dev]"
ruff check .
pytest
```

The demo page's inline script is run for real under jsdom, which needs Node 24:

```sh
npm ci
npm test
```

CI runs both.

## Running costs

The demo is kept free (ADR-0009). The budget alert, Log Analytics (off) and scale-to-zero setup are in [docs/cost-guardrails.md](docs/cost-guardrails.md).

# emv-tlv-explainer

Decode EMV chip-card data (TLV Data and Card Responses) and get a plain-English explanation of what it means.

A Python (FastAPI) service that decodes EMV data against a curated, source-attributed tag dictionary, flags anything unusual, and explains the result in plain English from curated notes. Decoding and explanations are fully deterministic, with no AI model at runtime, so the demo is free to run and gives the same answer every time. Deployed to Azure.

Built AI-native, in the open: the spec, decision records, issues and pull requests are all here, made with Claude Code.

> Uses public EMV specification data and synthetic test data only. No real card, cardholder or issuer data.

**Live:** https://emv-tlv-explainer.salmondune-3eeca87f.swedencentral.azurecontainerapps.io

Status: complete. All planned issues are closed and the app is deployed.

## Using it

Open the [live app](https://emv-tlv-explainer.salmondune-3eeca87f.swedencentral.azurecontainerapps.io) in a browser: paste hex, pick the Kind, and read the Decode Tree and Explanation, or load one of the synthetic examples. The API is `POST /explain` with `{"hex": "...", "kind": "tlv" | "response"}`.

The app scales to zero when idle, so the first visit after a quiet spell takes about 20 seconds while it starts; after that it responds straight away.

## Running costs

The demo is kept free (ADR-0009). The budget alert, Log Analytics (off) and scale-to-zero setup are in [docs/cost-guardrails.md](docs/cost-guardrails.md).

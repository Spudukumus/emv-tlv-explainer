# emv-tlv-explainer

Decode EMV chip-card data (TLV Data and Card Responses) and get a plain-English explanation of what it means.

A Python (FastAPI) service that decodes EMV data against a curated, source-attributed tag dictionary, flags anything unusual, and explains the result in plain English from curated notes. Decoding and explanations are fully deterministic, with no AI model at runtime, so the demo is free to run and gives the same answer every time. Deployed to Azure.

Built AI-native, in the open: the spec, decision records, issues and pull requests are all here, made with Claude Code.

> Uses public EMV specification data and synthetic test data only. No real card, cardholder or issuer data.

Status: design in progress.

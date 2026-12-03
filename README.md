# emv-tlv-explainer

Decode EMV chip-card data (BER-TLV records and card responses) and get a plain-English explanation of what it means.

A Python (FastAPI) service that parses EMV data against the public EMV tag dictionary, with a Claude-powered endpoint that explains the result and flags anything unusual. Deployed to Azure.

Built AI-native, in the open: the spec, decision records, issues and pull requests are all here, made with Claude Code.

> Uses public EMV specification data and synthetic test data only. No real card, cardholder or issuer data.

Status: design in progress.

# Explanations are assembled from curated Notes; no AI model at runtime

This is a free public showcase for a job search, and it must cost nothing to run. So the Explanation is not written by an AI model. The parser assembles it deterministically from curated Notes: plain-English text we write for each tag, Interpretation and Flag. That makes it free, instant and identical for the same input, with no quota a visitor could hit and nothing to abuse. The cost is writing the Notes, and Explanations that read more like templates than prose.

## Considered Options

- **Claude explains the masked Decode Tree** (the original ADR-0002), guarded by a per-IP rate limit, a daily cap on calls and a cache: rejected, because every call is billed.
- **A free tier of a hosted AI model service** (Gemini, GitHub Models, Groq, Cloudflare Workers AI): rejected as the baseline. Quotas could show a recruiter an error, terms often restrict use behind a public service or allow training on inputs, and free tiers change. It could come back later as an optional extra on top of the Notes.
- **Visitors supply their own API key**: rejected; most visitors won't have one.
- **A small open-source model inside the container**: rejected; a multi-GB image, slow CPU-only answers and long start-ups after scaling to zero.

## Consequences

- Supersedes ADR-0002. The parser still produces the Decode Tree, Interpretations and Flags deterministically, and now the Explanation too.
- No rate limit, call cap, cache or API key is needed for Explanations.
- Hosting stays on Azure Container Apps (ADR-0004) inside the monthly free allowance, with a $1 budget alert on the subscription and Log Analytics turned off or capped, so any charge is caught early.
- With no cost to separate, the API is a single `POST /explain` returning the masked Decode Tree and its Explanation. Any future optional AI layer gets its own endpoint.
- The Explanation's summary comes from a fixed template filled with parser facts: the Kind, the Status Word and its meaning, the top-level Template, the number of Data Objects, and the Flag count with the most serious Flag first.
- Tag Notes live in the Tag Dictionary JSON next to each tag; Flag Notes live in a Flag Catalogue JSON keyed by Flag code, and Status Word Notes in a Status Word List JSON keyed by Status Word. Every Note records a public source for the facts it states, extending ADR-0003's rule; the wording is our own.

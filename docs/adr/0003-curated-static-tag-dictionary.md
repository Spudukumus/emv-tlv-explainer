# Curated static Tag Dictionary in the repo

The EMVCo Books are copyrighted and scheme-proprietary tags are partly undocumented, so we ship a curated Tag Dictionary as JSON in the repo, recording a public source for every entry, rather than fetching one at runtime. v1 covers EMV Book 3 tags plus publicly documented Visa/Mastercard `9Fxx` tags; anything else is a Proprietary Tag, decoded structurally and labelled unknown, never given a guessed meaning.

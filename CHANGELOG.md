# Changelog

## 1.1.0 — 2026-12-26

- Opt-in `--matrix-max-parallel N` (1–256) reviews explicit per-matrix job parallelism, including reusable workflow callers.
- Three sanitized warning codes for missing, excessive and dynamic limits; invalid selected settings produce input errors. No matrix expansion, execution or network access.
- Defaults and JSON schema remain unchanged. CI self-audit now exercises the matrix cap.
- Synthetic regression tests cover boundaries, dynamic values, malformed settings, redaction and CLI exit behavior.

## 1.0.0 — 2026-12-24

- Initial offline Python CLI for authorized local workflow policy review.
- Explicit token permission and write allow-list checks, external action/reusable workflow SHA-shaped references, container digest-shaped references, and bounded job time budgets.
- Bounded ordinary file traversal, UTF-8 and strict safe YAML parsing with sanitized failure reporting.
- Deterministic text/JSON output; failure thresholds and explicit input error semantics.
- Synthetic clean and review fixtures, regression tests and Linux/Windows CI.
- Complete operator documentation with Windows instructions.

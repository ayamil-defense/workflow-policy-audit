# Changelog

## 1.7.0 — 2027-01-02

- Add opt-in same-job exact literal step ID uniqueness checks, sanitized structural findings and selected ID validation. Reject malformed or blank literal run declarations without executing them.
- Add opt-in local raw-byte SHA-256 fingerprint, byte count and explicit audit coverage in JSON schema 2 or text; retain default schema 1 and existing exit semantics.
- Add synthetic CLI/validation/coverage tests and matching README and operating guide; no network or runtime access.

## 1.6.1 — 2027-01-01

- Validate supported explicit token permission scopes and their access levels; recognize code-quality and copilot-requests and read-only vulnerability-alerts, and reject invalid read on id-token/copilot-requests. Unknown scope now causes incomplete input, not false compliance.

## 1.6.0 — 2026-12-31

- Add opt-in `--review-runner-selection`: review explicit self-hosted labels, dynamic runner selection and runner group declarations. Findings contain no runner labels or groups, and no runner discovery, execution or network activity occurs. Default policy unchanged.

## 1.5.0 — 2026-12-30

- Add opt-in `--review-concurrency` for explicit root and job concurrency declarations. Five sanitized review codes cover cancellation, dynamic text, non-ASCII equality, and repeated same-file case-insensitive ASCII group names.
- Review selected queue and cancellation shapes, including the documented incompatible literal max/true combination. Unsupported selected declarations result in incomplete input reports.
- Preserve default policy and JSON schema; add synthetic fixture, tests and Windows usage guidance. No expression evaluation, network traversal, cross-file scheduling inference or workflow execution.

## 1.4.0 — 2026-12-29

- Add optional `--step-max-timeout N` (1–360) for explicit per-step runner time budgets, dynamic values, and consistency with literal enclosing job timeouts.
- Four sanitized warning codes, no expression evaluation, execution, recursive traversal or runtime estimation; malformed selected declarations return incomplete reports.
- Preserve default behavior and JSON schema; add synthetic fixture, regression coverage and Windows usage instructions.

## 1.3.0 — 2026-12-28

- Add opt-in `--review-job-dependencies` for same-file literal `needs` declarations, including reusable workflow callers.
- DEP001 reports unresolved exact references; DEP002 reports duplicate entries; DEP003 reports dependency cycles. Reports do not expose actual identifiers or cycle paths.
- Iterative bounded graph review (2,000 jobs and 10,000 literal entries per workflow); malformed declarations are input errors. No condition evaluation, matrix expansion, remote traversal or execution.
- Preserve previous defaults and JSON schema; add synthetic graph fixture, regression coverage and CI self-audit of the new rule.

## 1.2.0 — 2026-12-27

- Opt-in `--review-failure-tolerance` reviews explicit `continue-on-error` declarations on runner jobs and steps, with sanitized FAIL001 and FAIL002 warning codes.
- Omitted/false values remain clean; invalid selected declarations and unsupported reusable caller declarations return incomplete input reports.
- No expression evaluation, command inspection, dependency traversal or network access. Default policy and JSON schema remain unchanged.
- Added a synthetic failure-tolerance fixture, regression coverage, documented example output and CI self-review of the new policy.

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

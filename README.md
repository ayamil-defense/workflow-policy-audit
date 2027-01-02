# Workflow Policy Audit

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square)](https://www.python.org/)
[![Scope](https://img.shields.io/badge/Scope-offline%20defensive-178260?style=flat-square)](#scope)
[![Version](https://img.shields.io/badge/Version-1.7.0-334155?style=flat-square)](CHANGELOG.md)

**A small, transparent, local GitHub Actions configuration reviewer.**

> Ayamil Defense · defensive software engineering. This tool reviews literal workflow settings from an authorized local checkout. It never visits a URL, runs a workflow, loads an action, or reads credential stores. A finding is a review prompt, not evidence of an exploitable vulnerability.

[Quick start](#quick-start) · [Policy rules](#policy-rules) · [Example results](#example-results) · [Exit codes](#exit-codes) · [Operating guide](docs/OPERATING_GUIDE.md) · [Changelog](CHANGELOG.md)


Permission maps use a bounded supported scope list, including newer documented code-quality, copilot-requests and vulnerability-alerts; unsupported keys and invalid per-scope access levels return an incomplete input result without echoing raw keys. The tool does not query GitHub or infer live permission grants.

## Why this project exists

Reviewing changes to an automation pipeline can be repetitive. This command provides a focused, deterministic checklist for explicit token permissions, dependency references, job time budgets, optional matrix parallelism, failure-tolerance declarations and literal job dependency consistency. It is intended for a maintainer reviewing their own source before committing a change, or for a reviewer working from an approved local copy.

| Policy area | What this tool examines | What it does **not** establish |
|---|---|---|
| Permissions | Literal workflow/job declarations and inheritance | The true effective permissions of a running token |
| Dependencies | Literal external action and reusable workflow pins; container digest-shaped references | Identity, provenance, existence, integrity or safety of the dependency |
| Time budgets | Explicit runner jobs' integer timeouts and unknown dynamic values | Actual runtime or resource consumption |
| Step budgets (opt-in) | Explicit `steps[*].timeout-minutes`, selected cap and enclosing literal job budget | Actual duration, combined step duration or timeout enforcement |
| Matrix concurrency (opt-in) | Explicit literal `strategy.max-parallel` per matrix job | Total jobs, actual simultaneous execution, runner availability or billing |
| Failure tolerance (opt-in) | Explicit job and step `continue-on-error` declarations | Actual job result, required-check status or branch protection |
| Job dependency consistency (opt-in) | Literal `needs` references within a single workflow; duplicate, unresolved and cyclic dependencies | Runtime ordering, actual job outcomes, conditional branches or expanded matrices |
| Concurrency (opt-in) | Explicit workflow/job group text, cancellation, queue shape and repeated same-file ASCII groups | Actual scheduling, runtime cancellation, computed groups or cross-file conflicts |
| Step identifiers (opt-in) | Duplicate exact literal step IDs within each runner job | Runtime output resolution or equality of dynamic values |
| Evidence (opt-in) | Bounded local file-byte SHA-256 fingerprint and audit coverage | Authenticity, remote state or runtime integrity |
| Input validation | Bounded UTF-8 YAML and selected structural fields; nonempty string run declarations | Full GitHub Actions schema validity |

## Quick start

Python 3.10 or later, a shell and one dependency are required. Initial dependency installation may use your approved package index; **the audit command itself is offline**. A pre-provisioned local environment with PyYAML 6.0.3 can run without network connectivity.

### Linux/macOS

From an authorized checkout of this project:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python workflow_policy_audit.py --version
python workflow_policy_audit.py examples/clean --fail-on warning --review-failure-tolerance --review-job-dependencies
```

### Windows PowerShell

No activation or policy change required:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe workflow_policy_audit.py --version
.\.venv\Scripts\python.exe workflow_policy_audit.py examples\clean --fail-on warning
```

### Review your authorized repository

Supply the **repository root**, not a file or a URL. Only immediate `.yml` / `.yaml` files under `.github/workflows` are examined.

```sh
python workflow_policy_audit.py /path/to/local/checkout
python workflow_policy_audit.py /path/to/local/checkout --format json
python workflow_policy_audit.py /path/to/local/checkout --fail-on warning --max-timeout 60
```

For a release pipeline with an independently reviewed need for a specific write scope, repeat `--allow-write` for each permitted scope:

```sh
python workflow_policy_audit.py /path/to/local/checkout --allow-write pages --allow-write id-token
```

For resource-conscious CI, opt in to a maximum per matrix job (1–256):

```sh
python workflow_policy_audit.py /path/to/local/checkout --matrix-max-parallel 4 --fail-on warning
```

The policy requests an explicit positive integer no greater than the chosen limit whenever a job declares a matrix. Missing, excessive and dynamic limits are review warnings; invalid selected settings make the report incomplete. With the switch omitted, the previous policy is unchanged. This check does not expand matrix combinations, resolve expressions or estimate costs, and does not limit non-matrix jobs or entire workflows.

For review of required CI checks, opt in to failure-tolerance declaration review:

```sh
python workflow_policy_audit.py /path/to/local/checkout --review-failure-tolerance --fail-on warning
```

Explicit `continue-on-error: true` and expression-shaped dynamic values receive review warnings at runner-job or step locations. Explicit false and omitted declarations do not produce these warnings. Unsupported values result in an input error; a reusable-workflow caller declaration is unsupported in this mode, and called workflow contents are never followed. This option does not inspect shell commands, evaluate expressions, resolve required checks or infer actual workflow outcomes. Tolerating an optional experiment may be intentional; review each finding against the intended CI contract. The previous default behavior is unchanged.

For review of CI job orchestration, opt in to literal dependency graph consistency:

```sh
python workflow_policy_audit.py /path/to/local/checkout --review-job-dependencies --fail-on warning
```

The rule accepts an omitted `needs` declaration, a literal job identifier, or a list of literal identifiers (including an empty list). It checks exact identifier matches within the same workflow, warns about repeated entries, and uses bounded iterative graph traversal to report cycles among declared jobs. Missing identifiers and cycles are errors under this opt-in policy; unsupported declaration shapes, including null or expression-shaped values, produce an incomplete input report. Reusable workflow caller dependencies are checked at the caller's level, not recursively. Matrix combinations, conditional `if` expressions, actual execution order, required check configuration and inter-workflow dependencies are not evaluated. Maximum per workflow: 2,000 declared jobs and 10,000 literal dependency entries, including duplicates. Omitting this switch preserves the prior default policy.

To request explicit per-step time budgets for runner jobs, use the opt-in cap:

```sh
python workflow_policy_audit.py examples/step-budgets --step-max-timeout 10 --fail-on warning
```

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe workflow_policy_audit.py examples\step-budgets --step-max-timeout 10 --format json
```

The selected integer cap is 1–360 minutes. Omitted step timeouts, values above the cap, dynamic expressions and explicit values above the enclosing literal job timeout receive review warnings. The two upper-bound findings may both apply to one step. Only literal positive integers in 1–360 or expression-shaped values are accepted; other selected declarations produce an incomplete input report. The default remains unchanged. The tool never evaluates expressions, runs commands, totals or estimates step duration, assumes actual enforcement, or visits called workflows. See [official workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstepstimeout-minutes).

For review of explicit workflow and job concurrency declarations, opt in to the local configuration check:

```sh
python workflow_policy_audit.py examples/concurrency --review-concurrency --fail-on warning
```

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe workflow_policy_audit.py examples\concurrency --review-concurrency --format json
```

Omitted concurrency declarations are accepted. A non-empty literal string or mapping with a group is supported. Explicit true cancellation and expression-shaped cancellation are warnings. Dynamic group text (containing an expression opener), non-ASCII group names, and repeated ASCII literal groups compared case-insensitively within the same workflow trigger review warnings. The queue setting accepts the documented literal values single or max; the combination of max and literal true cancellation is an incomplete input report. Missing, null or unsupported selected values are input errors. Repeated group declarations may be intentional and are not proof of a runtime conflict. Expressions are never interpreted, dynamic syntax is not fully validated, and no cross-file group analysis, scheduling, workflow execution, platform changes or called workflow traversal occurs. See the [official GitHub concurrency guidance](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency). The previous default behavior remains unchanged.

These flags adjust only review policy. The audit never grants permissions, modifies your workflow, or changes repository settings. Always keep exceptions narrowly scoped and recorded in your own review process. `write-all` remains an error.

## Policy rules

| Code | Level | Meaning and suggested review |
|---|---|---|
| PERM001 | Error | Broad write declaration. Replace it with explicit least-privilege scopes. |
| PERM002 | Warning | Broad read declaration. Review whether a narrower scope is sufficient. |
| PERM003 | Error | Write level on a scope not present in your explicit local allow list. Review why it is required. |
| PERM004 | Error | Neither the job nor workflow has an explicit declaration. Make the intended policy visible. |
| REF001 | Error | External action/reusable workflow lacks a full SHA-shaped literal pin. Review and pin the intended source revision. |
| REF002 | Error | Container reference lacks a SHA-256-digest-shaped literal pin. Review source and digest before pinning. |
| REF003 | Warning | Local action/reusable workflow reference. Local referenced content remains outside this audit. |
| TIME001 | Warning | No explicit runner job timeout. Select a reasonable bound. |
| TIME002 | Warning | Job timeout exceeds your `--max-timeout` value. |
| TIME003 | Warning | Dynamic runner job timeout; not evaluated locally. |
| MATRIX001 | Warning | Opt-in matrix review: explicit maximum parallel jobs missing. |
| MATRIX002 | Warning | Opt-in matrix review: literal maximum exceeds the selected policy cap. |
| MATRIX003 | Warning | Opt-in matrix review: dynamic maximum cannot be evaluated offline. |
| FAIL001 | Warning | Opt-in failure-tolerance review: an explicit literal declaration allows a job or step to fail without necessarily failing its enclosing result. Review whether that check should be required. |
| FAIL002 | Warning | Opt-in failure-tolerance review: a dynamic declaration requires manual review. |
| DEP001 | Error | Opt-in job dependency review: a literal dependency does not exactly match a declared job identifier in this workflow. |
| DEP002 | Warning | Opt-in job dependency review: repeated literal dependency entries. |
| DEP003 | Error | Opt-in job dependency review: a cycle exists among declared jobs. |
| STEP001 | Warning | No explicit step timeout; select a budget if needed. |
| STEP002 | Warning | Literal step timeout exceeds the selected maximum. |
| STEP003 | Warning | Dynamic step timeout requires manual review. |
| STEP004 | Warning | Literal step timeout exceeds the enclosing literal job timeout. |
| CONC001 | Warning | Explicit cancellation of an in-progress run or job requires review. |
| CONC002 | Warning | Dynamic cancellation cannot be evaluated offline. |
| CONC003 | Warning | Dynamic group text cannot be compared offline. |
| CONC004 | Warning | Case-insensitive ASCII literal group repeated in this workflow. |
| CONC005 | Warning | Non-ASCII group equality requires manual review. |
| STEPID001 | Error | Repeated exact literal step identifier within one runner job (opt-in). |

An empty `permissions: {}` is a valid explicit declaration. If a job has its own declaration, it is reviewed directly; otherwise the workflow declaration applies for this policy check. The command reports a root declaration once even when jobs override it. A reusable workflow call is checked for a reference pin but not audited recursively, so its timeout is not assumed.

## Example results

Fixtures are harmless synthetic examples, not runnable production pipelines. A clean example:

```text
Files: 1; errors: 0; warnings: 0; input errors: 0.
```

A review example:

```sh
python workflow_policy_audit.py examples/review --fail-on warning
```

```text
WARNING PERM002 ".github/workflows/check.yml" workflow.permissions: Review whether explicit per-scope read permissions would suffice.
WARNING TIME002 ".github/workflows/check.yml" job[1]: Review timeout: exceeds the selected policy maximum.
Files: 1; errors: 0; warnings: 2; input errors: 0.
```

An opt-in example with three intentionally optional synthetic declarations:

```sh
python workflow_policy_audit.py examples/failure-tolerance --review-failure-tolerance --fail-on warning
```

```text
WARNING FAIL001 ".github/workflows/check.yml" job[1].continue-on-error: Review whether this failure-tolerant check should be required.
WARNING FAIL001 ".github/workflows/check.yml" job[1].step[1].continue-on-error: Review whether this failure-tolerant check should be required.
WARNING FAIL002 ".github/workflows/check.yml" job[1].step[2].continue-on-error: Dynamic failure tolerance cannot be evaluated offline.
Files: 1; errors: 0; warnings: 3; input errors: 0.
```

The final example returns exit 1 under the selected warning threshold; without the opt-in switch it returns exit 0.

An opt-in graph review fixture contains an unresolved identifier, repeated entry and a cycle:

```sh
python workflow_policy_audit.py examples/job-dependencies --review-job-dependencies --fail-on warning
```

```text
WARNING DEP002 ".github/workflows/check.yml" job[1].needs: Review repeated literal job dependencies.
ERROR DEP001 ".github/workflows/check.yml" job[1].needs: A literal dependency does not exactly match a declared job identifier.
ERROR DEP003 ".github/workflows/check.yml" workflow.jobs: Review a cycle in the literal job dependency graph.
Files: 1; errors: 2; warnings: 1; input errors: 0.
```

This returns exit 1 with the opt-in switch, including at the default error threshold; it returns exit 0 without the switch. Findings identify source positions, not the actual dependency names or cycle path. One cycle finding is issued per workflow with a known directed cycle; referenced but undeclared jobs are reported separately and omitted from cycle analysis.

Each job and step location is a 1-based position in source order. Values, shell commands, action repository names and absolute paths are not included in report contents. Workflow filenames appear as repository-relative strings; review report privacy before sharing.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | No policy finding at selected failure threshold and all inputs processed |
| 1 | Policy findings at selected threshold |
| 2 | Invalid input, unreadable/missing workflow directory, unsupported syntax, parser/dependency problem, or exceeded limit; report is incomplete |

Default threshold is error. Set `--fail-on warning` when any review finding should block the gate. In JSON mode the output has a versioned `schema`, number of discovered `files`, severity `counts`, `findings`, `input_errors`, and `exit_code`. The process exit code, not merely the counts, is authoritative. Do not mark an incomplete report as passing.

## Scope

- Local, read-only, owner-authorized files; no network requests or subprocess execution.
- No runtime policy verification, credential discovery, code inspection, or action execution.
- Standard YAML subset; aliases, anchors, explicit tags, duplicate map keys, complex/non-string keys and multiple documents are rejected. A successful report does not validate every GitHub-supported field.
- Bounded input: 1 MiB per workflow, 200 workflow files, 10,000 directory entries, 16 MiB aggregate UTF-8 text, 50,000 YAML parser events and 40 nested collections per workflow, 10,000 total findings. Opt-in dependency review additionally limits 2,000 jobs and 10,000 declared dependency entries per workflow. An exceeded limit is a failing input error, not a partial success.
- Ordinary files and directories only; symbolic links/reparse points are rejected, and file identity and size are checked when reading. Use a stable local checkout: no snapshot isolation against concurrent directory changes.
- No nested workflow directories or implicit repository traversal. No automatic fixes, no action metadata fetching, no declaration of vulnerability or proof of security.
- Dynamic expressions and transitive dependencies need a separate authorized human review.

## Testing

```sh
python -m unittest discover -s tests -v
python workflow_policy_audit.py . --fail-on warning --matrix-max-parallel 4 --review-failure-tolerance --review-job-dependencies
python workflow_policy_audit.py examples/clean --fail-on warning --review-failure-tolerance --review-job-dependencies
```

The included CI definition runs the tests and all three selected opt-in policies as part of its strict self-audit on Ubuntu and Windows with Python 3.10 and 3.13. It uses explicit read permissions, bounded timeout, explicit matrix parallelism and SHA-pinned workflow references; local test results do not stand in for actual remote CI outcomes.

## Project map

```text
workflow_policy_audit.py     bounded parser, rules and CLI
requirements.txt             pinned runtime dependency
examples/clean/              synthetic strict-pass fixture
examples/review/             synthetic review fixture
examples/failure-tolerance/  synthetic optional-check policy fixture
examples/job-dependencies/   synthetic dependency review fixture
tests/test_audit.py           parser, policy and CLI regression tests
docs/OPERATING_GUIDE.md       detailed usage and interpretation
.github/workflows/tests.yml  multi-platform CI definition
CHANGELOG.md                 version history
```

## References

- [GitHub Actions workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
- [GitHub Actions job dependencies](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idneeds)
- [GitHub Actions job failure tolerance](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idcontinue-on-error)
- [GitHub Actions matrix parallelism](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/run-job-variations#defining-the-maximum-number-of-concurrent-jobs)
- [GitHub Actions secure use reference](https://docs.github.com/en/actions/reference/security/secure-use)

The policy is intentionally smaller than those references. It is not a compliance certification, official GitHub product, or substitute for manual review.

Developed by [Ayamil](https://ayamilcoders.com/) [Defense](https://github.com/ayamil-defense).


## Runner selection review

Add `--review-runner-selection` when reviewing authorized local workflow declarations. RUNNER001 flags an explicit literal self-hosted label, RUNNER002 flags embedded dynamic selection text, and RUNNER003 flags an explicitly selected group for independent trust-boundary review. Supported selected shapes are literal text, lists and group/labels mappings; unsupported shapes result in an incomplete input report. No label or group value is printed. No runner discovery, contact or execution is performed; this does not establish a runner's actual ownership, trust or availability.

## Step identifier and local evidence review (v1.7.0)

```sh
python workflow_policy_audit.py examples/clean --review-step-identifiers --include-evidence --format json
```

`--review-step-identifiers` checks explicitly declared step IDs in runner jobs independently: identifiers must match the conservative literal pattern `[A-Za-z_][A-Za-z0-9_-]*`. Repeated exact IDs produce STEPID001 at the later step's ordinal; omitted IDs are valid. Invalid selected declarations return exit 2. The tool does not infer case-insensitive runtime equivalence, read action outputs, evaluate expressions, inspect shell commands, or follow called workflows. Non-string and blank `run` declarations are now incomplete input under all policies; a literal multiline command string remains supported but is never executed.

`--include-evidence` additionally provides SHA-256 of the exact bounded local bytes read (including BOM and line endings), byte count, ordinary relative filename, and `audited` or `input_error` status. An entry is included only for a successful bounded byte read within the aggregate budget; discovered/audited/not_audited counts include unreadable and unprocessed candidates. An audited entry may have policy findings. Exit 2 still means incomplete overall. Default JSON schema 1 remains unchanged, and this option selects schema 2 with the new `evidence` object. Fingerprints are not signatures, do not identify remote content, and cannot prove execution or authenticity. They may permit correlation with known files; keep such optional reports private. Reports contain no workflow content or step identifier values.

# Operating guide

## Before a review

1. Obtain a stable local checkout you own or have explicit authorization to assess.
2. Inspect the intended folder and ensure `.github/workflows` uses ordinary local directories. Do not point this program to unrelated personal or system directories.
3. Use a trusted Python 3.10+ environment and the pinned dependency in `requirements.txt`. Initial installation is separate from the offline audit. Windows PowerShell can invoke `.\.venv\Scripts\python.exe` directly without modifying execution policy.
4. Run `python workflow_policy_audit.py examples/clean --fail-on warning`; expect exit 0.

## Choose a threshold

Run the default policy first; errors fail, warnings remain visible. For a fully explicit review gate, set `--fail-on warning`. Use `--max-timeout 1..360` to select a sensible upper bound in minutes. The default is 120 minutes.

For matrix-job resource planning, optionally use `--matrix-max-parallel N` (1–256) with `--fail-on warning`. MATRIX001 identifies a missing explicit cap, MATRIX002 an excessive cap, and MATRIX003 a dynamic cap requiring manual review. Choose the cap according to your own runner capacity and workload. Only literal job strategies with a matrix are checked; dynamic matrix expressions are not expanded, and reusable workflow internals are not inspected. Non-matrix jobs and workflow-wide concurrency are outside this rule. Invalid strategy/matrix/cap shapes within this selected check result in incomplete reports, not success. Without this switch, the existing policy behavior is unchanged.

Select `--review-failure-tolerance` to review literal or expression-shaped `continue-on-error` declarations on runner jobs and steps. FAIL001 flags explicit true; FAIL002 flags a dynamic value. False or omitted declarations produce no finding. An invalid selected value or a declaration on a reusable caller causes an incomplete input report. Use the warning threshold to gate a reviewed policy. These checks inspect declaration shapes only; they cannot tell whether a job or step is a required check, read a called workflow, examine commands, interpret actual test outcomes or change GitHub configuration.

Select `--review-job-dependencies` to compare literal `needs` declarations with local job identifiers in a single workflow. DEP001 indicates an unresolved exact match; DEP002 indicates a repeated reference; DEP003 indicates a cycle among declared jobs. Review DEP003 in the workflow editor: it is a graph-level finding, not a path listing. Missing declarations and empty lists are accepted. Malformed selected declarations cause an incomplete report. The graph traversal is iterative with a 2,000-job and 10,000-entry bound per workflow; duplicates count toward the entry bound. Reusable caller dependencies are included, but called workflows, job conditionals and matrix expansion are not interpreted. This does not establish actual runtime ordering or check success. With this switch omitted, earlier policy behavior is unchanged.

For explicitly bounded individual runner steps, select `--step-max-timeout N` (1–360 inclusive). Use STEP001 for a missing declaration, STEP002 for a timeout above the chosen cap, STEP003 for an expression-shaped value needing manual review, and STEP004 if the selected step's literal timeout exceeds its literal enclosing job timeout. STEP002 and STEP004 may both appear. Null, other shapes, fractional values and out-of-range integers result in incomplete input errors. Omit the switch to retain previous behavior. Called workflows, actual runtime, execution limits and aggregate step timing are outside this check.

Windows PowerShell: `.\.venv\Scripts\python.exe workflow_policy_audit.py examples\step-budgets --step-max-timeout 10 --fail-on warning`. This intentionally warning-producing synthetic example returns exit 1. The default threshold returns 0 with warnings visible. No policy or execution changes are made.

Use `--review-concurrency` to review explicit workflow- and job-level concurrency settings, including reusable callers, without following them. CONC001 and CONC002 flag literal true and dynamic cancellation respectively; CONC003 identifies group text containing an expression opener, CONC004 repeats of an ASCII literal group (case-insensitive, same file only), and CONC005 non-ASCII group names needing manual equality review. Omitted settings are accepted. Unsupported declaration, group, cancellation or queue shapes cause incomplete reports; an explicit max queue combined with true cancellation is also an input error. Interpret each warning in context: shared groups may be intentional. No dynamic syntax evaluation, runtime scheduling, cross-file collision detection or repository changes are attempted. Windows example: `.\.venv\Scripts\python.exe workflow_policy_audit.py examples\concurrency --review-concurrency --fail-on warning` returns exit 1 for the synthetic fixture. The default threshold returns 0 with warnings. Omit the flag to preserve prior behavior.

For a specific workflow that genuinely needs write permission, use the narrowest documented permission as `--allow-write NAME`. Repeat the switch as needed. This is a local policy allow-list, not enforcement of actual GitHub settings. Run each independently authorized checkout by itself; exceptions for one project should not become a blanket exception.

## Review the findings

- Read `file`, `code`, `level` and structural `location`. Job and step positions start at one and use YAML source order, so use your local editor to locate the setting.
- Review the corresponding declaration from official GitHub documentation. Narrow permissions, verify approved reference identity before pinning and consider sensible job timeouts.
- The output does not print YAML values, shell scripts, action names, or resolved paths, but a workflow filename alone can be sensitive. Keep output local unless sharing is authorized.
- Local reference warnings indicate a file boundary, not an automatic failure of that dependency. Verify the referenced resource in a separate local review.
- A syntactically pinned external reference is not a verification of that revision. This command never fetches the referenced code, checks provenance, evaluates expressions, resolves reusable workflows, or executes a job.
- When an input error occurs, address the issue or perform a manual review. No partial report is successful.

## Reporting and repeatability

`--format json` writes deterministic JSON to standard output. Use shell redirection only if desired:

```sh
python workflow_policy_audit.py /path/to/authorized/repo --format json > audit-report.json
```

On PowerShell, use the same switch after the Python executable path; inspect `$LASTEXITCODE` immediately following the command, or `echo $?` in a POSIX shell. Keep a record of the command policy flags alongside the report. Re-run the same flags after changes and compare rule codes and source positions.

Report fields:
- `schema`: output contract version (1 by default; 2 with explicit `--include-evidence`).
- `files`: number of discovered candidate files, even when later processing stops due to a limit.
- `counts`: number of policy errors and warnings, not parser errors.
- `findings`: fixed advice with relative filename and structural location.
- `input_errors`: sanitized explanation, potentially with a filename, or null for directory-level problems.
- `exit_code`: 0 pass, 1 selected threshold failed, 2 incomplete or invalid input.

## Maintenance and regression checks

Run the commands below from the tool directory:

```sh
python -m unittest discover -s tests -v
python workflow_policy_audit.py . --fail-on warning --matrix-max-parallel 4 --review-failure-tolerance --review-job-dependencies
python workflow_policy_audit.py examples/clean --fail-on warning --review-failure-tolerance --review-job-dependencies
python workflow_policy_audit.py examples/review --fail-on warning
python workflow_policy_audit.py examples/failure-tolerance --review-failure-tolerance --fail-on warning
python workflow_policy_audit.py examples/job-dependencies --review-job-dependencies --fail-on warning
```

The last three commands intentionally return 1. Review the bounds and limitations in the main README before adapting this tool. Keep a fixed policy version, run synthetic fixtures for new rules, and document why every new finding exists. Never add real secrets, raw client workflow content, externally targeted checks or offensive automation to the fixtures.

### Runner selection

Add `--review-runner-selection` to the existing offline workflow review command. RUNNER001–003 are warning-only trust-boundary review prompts, without outputting runner labels, groups or dynamic text; use `--fail-on warning` for a stricter review gate.

### Step identifiers and evidence coverage

Run `python workflow_policy_audit.py examples/clean --review-step-identifiers --include-evidence --format json`. Repeated exact literal IDs in the same runner job produce STEPID001 at the later structural step ordinal, never the real identifier. IDs in different jobs and omitted IDs are valid; invalid selected declarations produce exit 2. The conservative supported pattern is `[A-Za-z_][A-Za-z0-9_-]*`; dynamic expressions, runtime output access, and case-equivalence assumptions are outside scope. A `run` declaration must be a nonempty string, including a valid multiline string; no command execution or content inspection occurs.

When requested, JSON schema 2 adds `evidence`: algorithm, basis, discovered, audited, not_audited, and files containing relative name, raw byte count, SHA-256 and audited/input_error status. Text output includes the same coverage and fingerprints. The exact bytes, including UTF-8 BOM/line endings, are fingerprinted locally from the same bounded read used for parsing. Unreadable or aggregate-limit-exceeding candidates are not fingerprinted. Audited means parsing and policy review completed, even if policy findings occurred. A comparison from the same flags and same bytes is reproducible; a match is not evidence of remote identity, authenticity or a trusted execution. Never treat incomplete results as compliance. Optional fingerprints can correlate against known materials: handle them as private evidence, not public badges.

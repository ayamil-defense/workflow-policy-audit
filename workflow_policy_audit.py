"""Read-only, offline review of literal GitHub Actions workflow settings."""
from __future__ import annotations

import argparse
import copy
from collections import deque
from dataclasses import asdict, dataclass
import json
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

try:
    import yaml
except ImportError:
    yaml = None

VERSION = "1.7.0"
MAX_BYTES = 1024 * 1024
MAX_FILES = 200
MAX_ENTRIES = 10_000
MAX_EVENTS = 50_000
MAX_DEPTH = 40
MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_FINDINGS = 10_000
MAX_DEP_JOBS = 2_000
MAX_DEP_EDGES = 10_000
SHA = re.compile(r"[0-9a-fA-F]{40}\Z")
DIGEST = re.compile(r"docker://[^@\s]+@sha256:[0-9a-fA-F]{64}\Z")
ACTION_NAME = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]+)?\Z")
JOB_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\Z")
WRITE_KEYS = (
    "actions", "attestations", "checks", "contents", "deployments", "discussions",
    "id-token", "issues", "models", "packages", "pages", "pull-requests",
    "security-events", "statuses", "artifact-metadata", "code-quality", "copilot-requests",
)
READ_ONLY_KEYS = frozenset(("vulnerability-alerts",))
WRITE_ONLY_KEYS = frozenset(("id-token", "copilot-requests"))


class InputError(ValueError):
    """An unsupported or unsafe local input; error text never includes YAML values."""


if yaml is not None:
    class LiteralLoader(yaml.SafeLoader):
        """Keep the Actions 'on' key as a string; reject duplicate mappings."""
        yaml_implicit_resolvers = copy.deepcopy(yaml.SafeLoader.yaml_implicit_resolvers)

        def construct_mapping(self, node, deep=False):
            if not isinstance(node, yaml.MappingNode):
                raise InputError("expected mapping")
            result = {}
            for k, v in node.value:
                key = self.construct_object(k, deep=deep)
                # Numeric matrix values are allowed but mapping keys must be strings.
                if not isinstance(key, str) or key in result:
                    raise InputError("unsupported mapping key or duplicate key")
                result[key] = self.construct_object(v, deep=deep)
            return result

    for first, resolvers in list(LiteralLoader.yaml_implicit_resolvers.items()):
        LiteralLoader.yaml_implicit_resolvers[first] = [
            (tag, pattern) for tag, pattern in resolvers
            if tag != "tag:yaml.org,2002:bool"
        ]
    LiteralLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool",
        re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
        list("tTfF"),
    )


@dataclass(frozen=True)
class Finding:
    file: str
    level: str
    code: str
    location: str
    advice: str


def read_file_bytes(path: Path) -> bytes:
    """Bounded ordinary file read, no symlinks or Windows reparse points."""
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES or is_reparse(before):
            raise InputError("not a bounded ordinary file")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (not stat.S_ISREG(opened.st_mode) or opened.st_size > MAX_BYTES
                    or is_reparse(opened)
                    or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)):
                raise InputError("file changed or was too large")
            data = stream.read(MAX_BYTES + 1)
            after = os.fstat(stream.fileno())
            if (len(data) > MAX_BYTES or len(data) != opened.st_size
                    or (after.st_size, after.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns)):
                raise InputError("file changed or was too large")
        return data
    except OSError as exc:
        raise InputError("cannot read bounded UTF-8 file") from exc


def decode_source(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise InputError("cannot read bounded UTF-8 file") from exc


def read_file(path: Path) -> str:
    """Compatibility entry point for a bounded decoded workflow."""
    return decode_source(read_file_bytes(path))


def is_reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & 0x400)


def safe_directory(path: Path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or is_reparse(info):
        raise InputError("workflow path must use ordinary directories")


def discover(root: Path):
    # Reject symlink/reparse ancestry including the supplied root. This is not a
    # protection from another process maliciously swapping directory entries.
    root = Path(os.path.abspath(root))
    try:
        for parent in reversed(root.parents):
            safe_directory(parent)
        safe_directory(root)
        dot = root / ".github"
        safe_directory(dot)
        directory = dot / "workflows"
        safe_directory(directory)
        files = []
        with os.scandir(directory) as entries:
            for n, entry in enumerate(entries, 1):
                if n > MAX_ENTRIES:
                    raise InputError("directory entry limit exceeded")
                if Path(entry.name).suffix.lower() not in (".yml", ".yaml"):
                    continue
                if len(files) >= MAX_FILES:
                    raise InputError("workflow file limit exceeded")
                files.append(Path(entry.path))
        if not files:
            raise InputError("no workflow files found")
        return sorted(files, key=lambda p: p.name)
    except OSError as exc:
        raise InputError("cannot enumerate workflow directory") from exc


def parse_workflow(source: str):
    if yaml is None:
        raise InputError("PyYAML must be installed")
    # Separate event walk prevents unsafe object reconstruction and bounds
    # resource use before object construction. Reject aliases and tags explicitly.
    depth = 0
    try:
        for i, e in enumerate(yaml.parse(source, Loader=LiteralLoader), 1):
            if i > MAX_EVENTS:
                raise InputError("YAML event limit exceeded")
            if getattr(e, "anchor", None) is not None:
                raise InputError("YAML anchors and aliases are unsupported")
            if getattr(e, "tag", None) is not None:
                raise InputError("explicit YAML tags are unsupported")
            if isinstance(e, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                depth += 1
                if depth > MAX_DEPTH:
                    raise InputError("YAML depth limit exceeded")
            if isinstance(e, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                depth -= 1
        obj = yaml.load(source, Loader=LiteralLoader)
    except (yaml.YAMLError, ValueError, OverflowError, TypeError, RecursionError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError("unsupported or malformed YAML") from exc
    if not isinstance(obj, dict) or not isinstance(obj.get("jobs"), dict) or not obj["jobs"]:
        raise InputError("expected workflow with nonempty jobs mapping")
    event = obj.get("on")
    if not isinstance(event, (dict, list, str)) or not event:
        raise InputError("expected nonempty workflow event key")
    if isinstance(event, list) and any(not isinstance(x, str) for x in event):
        raise InputError("invalid workflow event list")
    return obj


def audit_document(doc, name, allowed_write=(), max_timeout=120, matrix_max_parallel=None, review_failure_tolerance=False, review_job_dependencies=False, step_max_timeout=None, review_concurrency=False, review_runner_selection=False, review_step_identifiers=False):
    results = []

    def add(level, code, location, advice):
        if len(results) >= MAX_FINDINGS:
            raise InputError("finding limit exceeded")
        results.append(Finding(name, level, code, location, advice))

    def permissions(value, location):
        if value == "write-all":
            add("error", "PERM001", location, "Replace broad write access with explicit minimum permissions.")
        elif value == "read-all":
            add("warning", "PERM002", location, "Review whether explicit per-scope read permissions would suffice.")
        elif isinstance(value, dict):
            for scope, access in value.items():
                if (scope not in WRITE_KEYS and scope not in READ_ONLY_KEYS
                        or access not in ("read", "write", "none")
                        or scope in READ_ONLY_KEYS and access == "write"
                        or scope in WRITE_ONLY_KEYS and access == "read"):
                    raise InputError("unsupported permission scope or access level")
                if access == "write" and scope not in allowed_write:
                    add("error", "PERM003", location, "Review a write scope not explicitly allowed by this policy.")
        else:
            raise InputError("unsupported permissions setting")

    def reference(value, location, reusable=False):
        if not isinstance(value, str) or not value.strip():
            raise InputError("uses must be a literal nonempty string")
        if value.startswith("./"):
            add("warning", "REF003", location, "Local reference is outside this file-only check; review it separately.")
            return
        if value.startswith("docker://"):
            if reusable:
                raise InputError("unsupported reusable workflow reference")
            if not DIGEST.fullmatch(value):
                add("error", "REF002", location, "Pin the container to a reviewed immutable digest.")
            return
        remote, marker, ref = value.rpartition("@")
        if not marker or not ACTION_NAME.fullmatch(remote) or not SHA.fullmatch(ref):
            add("error", "REF001", location, "Pin the external action or workflow to a reviewed full commit SHA.")

    def timeout(value, location):
        if value is None:
            add("warning", "TIME001", location, "Set a bounded job timeout appropriate for the workload.")
        elif type(value) is int:
            if value <= 0:
                raise InputError("timeout must be positive")
            if value > max_timeout:
                add("warning", "TIME002", location, "Review timeout: exceeds the selected policy maximum.")
        elif isinstance(value, str) and value.strip().startswith("${{"):
            add("warning", "TIME003", location, "Dynamic timeout cannot be evaluated offline.")
        else:
            raise InputError("unsupported job timeout")

    def step_timeout(step, job_limit, location):
        """Optional per-step literal budget, independent of the default job policy."""
        if step_max_timeout is None:
            return
        if "timeout-minutes" not in step:
            add("warning", "STEP001", location, "Declare an explicit time budget for this step.")
            return
        value = step["timeout-minutes"]
        if type(value) is int:
            if not 1 <= value <= 360:
                raise InputError("step timeout must be in 1..360")
            if value > step_max_timeout:
                add("warning", "STEP002", location, "Review step timeout: exceeds the selected policy maximum.")
            if type(job_limit) is int and value > job_limit:
                add("warning", "STEP004", location, "Step timeout exceeds its literal enclosing job timeout.")
        elif expression(value):
            add("warning", "STEP003", location, "Dynamic step timeout cannot be evaluated offline.")
        else:
            raise InputError("unsupported step timeout setting")

    def matrix_parallel(job, location):
        """Review explicit per-matrix parallelism without expanding any matrix."""
        if matrix_max_parallel is None or "strategy" not in job:
            return
        strategy = job["strategy"]
        if not isinstance(strategy, dict):
            raise InputError("unsupported strategy setting")
        if "matrix" not in strategy:
            return
        matrix = strategy["matrix"]
        if not isinstance(matrix, dict) and not expression(matrix):
            raise InputError("unsupported matrix setting")
        if "max-parallel" not in strategy:
            add("warning", "MATRIX001", location, "Declare a reviewed maximum number of simultaneous matrix jobs.")
            return
        value = strategy["max-parallel"]
        if type(value) is int:
            if value <= 0:
                raise InputError("matrix max-parallel must be positive")
            if value > matrix_max_parallel:
                add("warning", "MATRIX002", location, "Review matrix parallelism: exceeds the selected policy maximum.")
        elif expression(value):
            add("warning", "MATRIX003", location, "Dynamic matrix parallelism cannot be evaluated offline.")
        else:
            raise InputError("unsupported matrix max-parallel setting")

    def expression(value):
        if not isinstance(value, str):
            return False
        stripped = value.strip()
        return stripped.startswith("${{") and stripped.endswith("}}") and bool(stripped[3:-2].strip())

    def runner_selection(value, location):
        """Selected literal configuration review; never discover or contact runners."""
        if not review_runner_selection:
            return
        group = None
        if isinstance(value, dict):
            if not value or set(value) - {"group", "labels"}:
                raise InputError("unsupported runner selection mapping")
            if "group" in value:
                group = value["group"]
                if not isinstance(group, str) or not group.strip():
                    raise InputError("runner group must be nonempty text")
                add("warning", "RUNNER003", location, "Review runner group access and trust boundary separately.")
            labels = value.get("labels", [])
            if "labels" in value and labels == []:
                raise InputError("runner labels must not be empty")
        else:
            labels = value
        if isinstance(labels, str):
            labels = [labels]
        if not isinstance(labels, list) or (not labels and group is None):
            raise InputError("unsupported runner labels setting")
        if any(not isinstance(label, str) or not label.strip() for label in labels):
            raise InputError("runner labels must be nonempty text")
        if any(label.strip().lower() == "self-hosted" for label in labels):
            add("warning", "RUNNER001", location, "Review the persistent runner trust boundary and workload isolation.")
        if any("${{" in label for label in labels) or (group is not None and "${{" in group):
            add("warning", "RUNNER002", location, "Dynamic runner selection cannot be evaluated offline.")

    def failure_tolerance(mapping, location):
        """Inspect only explicit continue-on-error declarations, never step code."""
        if not review_failure_tolerance or "continue-on-error" not in mapping:
            return
        value = mapping["continue-on-error"]
        if value is False:
            return
        if value is True:
            add("warning", "FAIL001", location, "Review whether this failure-tolerant check should be required.")
        elif expression(value):
            add("warning", "FAIL002", location, "Dynamic failure tolerance cannot be evaluated offline.")
        else:
            raise InputError("unsupported continue-on-error setting")

    literal_groups = set()

    def concurrency(mapping, location):
        """Review selected concurrency declarations without evaluating expressions."""
        if not review_concurrency or "concurrency" not in mapping:
            return
        declaration = mapping["concurrency"]
        if isinstance(declaration, str):
            group, cancel, queue = declaration, False, "single"
        elif isinstance(declaration, dict):
            group = declaration.get("group")
            cancel = declaration.get("cancel-in-progress", False)
            queue = declaration.get("queue", "single")
        else:
            raise InputError("unsupported concurrency declaration")
        if not isinstance(group, str) or not group.strip():
            raise InputError("concurrency group must be a nonempty string")
        if queue not in ("single", "max"):
            raise InputError("unsupported concurrency queue setting")
        if cancel is True and queue == "max":
            raise InputError("incompatible concurrency cancellation and queue settings")
        if cancel is True:
            add("warning", "CONC001", location + ".cancel-in-progress",
                "Review whether canceling an in-progress run or job is appropriate.")
        elif expression(cancel):
            add("warning", "CONC002", location + ".cancel-in-progress",
                "Dynamic cancellation cannot be evaluated offline.")
        elif cancel is not False:
            raise InputError("unsupported concurrency cancellation setting")

        # Interpolated groups can embed expressions among literal text.
        if "${{" in group:
            add("warning", "CONC003", location + ".group",
                "Dynamic group text cannot be compared offline.")
        elif not group.isascii():
            add("warning", "CONC005", location + ".group",
                "Review non-ASCII group equality manually.")
        else:
            # GitHub documents case-insensitive group names. Limit exact
            # matching to ASCII; never emit group strings or expand expressions.
            key = group.lower()
            if key in literal_groups:
                add("warning", "CONC004", location + ".group",
                    "Review a case-insensitive literal group repeated in this workflow.")
            literal_groups.add(key)

    def job_dependencies(jobs):
        """Bounded literal needs graph; never interpret conditions or run workflows."""
        if not review_job_dependencies:
            return
        if len(jobs) > MAX_DEP_JOBS:
            raise InputError("dependency job limit exceeded")
        known = set(jobs)
        counts = dict.fromkeys(jobs, 0)
        dependants = {job_id: [] for job_id in jobs}
        edges = 0
        for position, (job_id, job) in enumerate(jobs.items(), 1):
            if "needs" not in job:
                continue
            raw = job["needs"]
            if isinstance(raw, str):
                raw = [raw]
            if not isinstance(raw, list) or any(not isinstance(ref, str) or not JOB_KEY.fullmatch(ref) for ref in raw):
                raise InputError("unsupported literal job needs setting")
            edges += len(raw)
            if edges > MAX_DEP_EDGES:
                raise InputError("dependency edge limit exceeded")
            refs = set(raw)
            loc = f"job[{position}].needs"
            if len(refs) != len(raw):
                add("warning", "DEP002", loc, "Review repeated literal job dependencies.")
            if refs.difference(known):
                add("error", "DEP001", loc, "A literal dependency does not exactly match a declared job identifier.")
            # Deduplicate and ignore missing references only for cycle analysis;
            # DEP001 records the missing references without revealing names.
            for ref in raw:
                if ref not in refs:
                    continue
                refs.remove(ref)
                if ref in jobs:
                    counts[job_id] += 1
                    dependants[ref].append(job_id)
        ready = deque(job_id for job_id, count in counts.items() if count == 0)
        processed = 0
        while ready:
            job_id = ready.popleft()
            processed += 1
            for dependent in dependants[job_id]:
                counts[dependent] -= 1
                if counts[dependent] == 0:
                    ready.append(dependent)
        if processed != len(jobs):
            add("error", "DEP003", "workflow.jobs", "Review a cycle in the literal job dependency graph.")

    concurrency(doc, "workflow.concurrency")
    if "permissions" in doc:
        permissions(doc["permissions"], "workflow.permissions")
    for position, (job_id, job) in enumerate(doc["jobs"].items(), 1):
        if not JOB_KEY.fullmatch(job_id) or not isinstance(job, dict):
            raise InputError("invalid job key or mapping")
        loc = f"job[{position}]"
        concurrency(job, loc + ".concurrency")
        matrix_parallel(job, loc + ".strategy.max-parallel")
        if "permissions" in job:
            permissions(job["permissions"], loc + ".permissions")
        elif "permissions" not in doc:
            add("error", "PERM004", loc, "Declare explicit job or workflow token permissions.")
        if "uses" in job:
            if "steps" in job or "runs-on" in job:
                raise InputError("reusable workflow job cannot include steps/runs-on")
            if review_failure_tolerance and "continue-on-error" in job:
                raise InputError("continue-on-error on reusable workflow caller is unsupported")
            reference(job["uses"], loc + ".uses", reusable=True)
            continue
        if "runs-on" not in job or not isinstance(job.get("steps"), list) or not job["steps"]:
            raise InputError("runner job needs runs-on and nonempty steps")
        runner_selection(job["runs-on"], loc + ".runs-on")
        timeout(job.get("timeout-minutes"), loc)
        failure_tolerance(job, loc + ".continue-on-error")
        identifiers = set()
        for n, step in enumerate(job["steps"], 1):
            if not isinstance(step, dict) or ("uses" in step) == ("run" in step):
                raise InputError("step must have exactly one uses or run key")
            if "run" in step and (not isinstance(step["run"], str) or not step["run"].strip()):
                raise InputError("run must be a nonempty literal string")
            if review_step_identifiers and "id" in step:
                identifier = step["id"]
                if not isinstance(identifier, str) or not JOB_KEY.fullmatch(identifier):
                    raise InputError("unsupported step identifier")
                if identifier in identifiers:
                    add("error", "STEPID001", loc + f".step[{n}].id",
                        "Review a repeated literal step identifier in this job.")
                identifiers.add(identifier)
            if "uses" in step:
                reference(step["uses"], loc + f".step[{n}].uses")
            failure_tolerance(step, loc + f".step[{n}].continue-on-error")
            step_timeout(step, job.get("timeout-minutes"), loc + f".step[{n}].timeout-minutes")
    job_dependencies(doc["jobs"])
    return results


def scan(root, allowed_write=(), max_timeout=120, matrix_max_parallel=None, review_failure_tolerance=False, review_job_dependencies=False, step_max_timeout=None, review_concurrency=False, review_runner_selection=False, review_step_identifiers=False, evidence=None):
    try:
        files = discover(root)
    except InputError as e:
        return [], [{"file": None, "error": str(e)}], 0
    findings, errors = [], []
    total_bytes = 0
    for f in files:
        relative = ".github/workflows/" + f.name
        entry = None
        try:
            raw = read_file_bytes(f)
            total_bytes += len(raw)
            if total_bytes > MAX_TOTAL_BYTES:
                errors.append({"file": relative, "error": "aggregate input limit exceeded"})
                break
            if evidence is not None:
                entry = {"file": relative, "bytes": len(raw),
                         "sha256": hashlib.sha256(raw).hexdigest(), "status": "input_error"}
                evidence.append(entry)
            source = decode_source(raw)
            batch = audit_document(parse_workflow(source), relative, allowed_write, max_timeout, matrix_max_parallel, review_failure_tolerance, review_job_dependencies, step_max_timeout, review_concurrency, review_runner_selection, review_step_identifiers)
            if len(findings) + len(batch) > MAX_FINDINGS:
                errors.append({"file": relative, "error": "aggregate finding limit exceeded"})
                break
            findings.extend(batch)
            if entry is not None:
                entry["status"] = "audited"
        except InputError as e:
            errors.append({"file": relative, "error": str(e)})
    return findings, errors, len(files)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="authorized local repository directory")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=("warning", "error"), default="error")
    parser.add_argument("--max-timeout", type=int, default=120, help="maximum desired job minutes (default 120)")
    parser.add_argument("--allow-write", choices=WRITE_KEYS, action="append", default=[], help="allow a reviewed write scope; repeat as needed")
    parser.add_argument("--matrix-max-parallel", type=int, help="opt in to explicit matrix parallelism review (1..256)")
    parser.add_argument("--review-failure-tolerance", action="store_true", help="opt in to job/step continue-on-error review")
    parser.add_argument("--review-job-dependencies", action="store_true", help="opt in to literal needs graph review")
    parser.add_argument("--step-max-timeout", type=int, help="opt in to explicit per-step time budget review (1..360)")
    parser.add_argument("--review-concurrency", action="store_true", help="opt in to explicit workflow/job concurrency review")
    parser.add_argument("--review-runner-selection", action="store_true", help="opt in to explicit runner trust-boundary and dynamic selection review")
    parser.add_argument("--review-step-identifiers", action="store_true",
                        help="opt in to literal same-job step identifier uniqueness review")
    parser.add_argument("--include-evidence", action="store_true",
                        help="opt in to local raw-byte fingerprints and audit coverage")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    if not 1 <= args.max_timeout <= 360:
        parser.error("--max-timeout must be 1..360")
    if args.matrix_max_parallel is not None and not 1 <= args.matrix_max_parallel <= 256:
        parser.error("--matrix-max-parallel must be 1..256")
    if args.step_max_timeout is not None and not 1 <= args.step_max_timeout <= 360:
        parser.error("--step-max-timeout must be 1..360")
    evidence = [] if args.include_evidence else None
    findings, errors, count = scan(args.root, args.allow_write, args.max_timeout, args.matrix_max_parallel, args.review_failure_tolerance, args.review_job_dependencies, args.step_max_timeout, args.review_concurrency, args.review_runner_selection, args.review_step_identifiers, evidence)
    evidence_report = None
    if evidence is not None:
        audited = sum(row["status"] == "audited" for row in evidence)
        evidence_report = {"algorithm": "sha256", "basis": "raw_local_file_bytes",
                           "discovered": count, "audited": audited,
                           "not_audited": count - audited, "files": evidence}
    tallies = {level: sum(f.level == level for f in findings) for level in ("error", "warning")}
    exit_code = 2 if errors else int(bool(tallies["error"] or (args.fail_on == "warning" and tallies["warning"])))
    if args.format == "json":
        report = {"schema": 2 if args.include_evidence else 1, "files": count, "counts": tallies,
                  "findings": [asdict(f) for f in findings], "input_errors": errors,
                  "exit_code": exit_code}
        if evidence_report is not None:
            report["evidence"] = evidence_report
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        for f in findings:
            print(f"{f.level.upper()} {f.code} {json.dumps(f.file)} {f.location}: {f.advice}")
        for e in errors:
            print(f"INPUT {json.dumps(e['file'])}: {e['error']}")
        print(f"Files: {count}; errors: {tallies['error']}; warnings: {tallies['warning']}; input errors: {len(errors)}.")
        if evidence_report is not None:
            print(f"Evidence: {evidence_report['audited']}/{count} candidates audited; SHA-256 of bounded local file bytes only.")
            for row in evidence:
                print(f"EVIDENCE {json.dumps(row['file'])} {row['status']} {row['bytes']} bytes {row['sha256']}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

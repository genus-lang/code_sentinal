"""AST Mutation Testing Engine (Section 20B).

Deliberately introduces small single-point Python AST mutations:
- Comparison boundary flips: > <-> >=, < <-> <=, == <-> !=
- Arithmetic flips: + <-> -, * <-> /
- Boolean return flips: return True <-> return False
- Guard removal: `if cond: raise ...` -> `pass`

Executes the repository's test suite inside isolated temporary copies via
`DockerSandboxRunner` (respecting `SANDBOX_ALLOW_LOCAL_FALLBACK=false` by default).
"""

from __future__ import annotations

import ast
import copy
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from app.core.config import Settings, get_settings
from app.sandbox.docker_runner import DockerSandboxRunner, copy_repo_safely
from app.schemas.evaluation import MutantResult, MutationTestReport

_CMP_SWAPS: dict[type[ast.cmpop], tuple[type[ast.cmpop], str]] = {
    ast.Gt: (ast.GtE, "> to >="),
    ast.GtE: (ast.Gt, ">= to >"),
    ast.Lt: (ast.LtE, "< to <="),
    ast.LtE: (ast.Lt, "<= to <"),
    ast.Eq: (ast.NotEq, "== to !="),
    ast.NotEq: (ast.Eq, "!= to =="),
}

_BINOP_SWAPS: dict[type[ast.operator], tuple[type[ast.operator], str]] = {
    ast.Add: (ast.Sub, "+ to -"),
    ast.Sub: (ast.Add, "- to +"),
    ast.Mult: (ast.Div, "* to /"),
}


@dataclass(frozen=True)
class MutantCandidate:
    mutant_id: str
    file_path: str
    line: int
    mutation_type: str
    description: str
    mutated_source: str


def generate_python_mutants(
    source: str,
    file_path: str,
    max_mutants: int = 15,
) -> list[MutantCandidate]:
    """Generate syntactically valid single-site AST mutants for a Python file."""
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return []

    mutants: list[MutantCandidate] = []
    counter = 0

    def _emit(mutated_tree: ast.AST, line: int, mut_type: str, desc: str) -> None:
        nonlocal counter
        if len(mutants) >= max_mutants:
            return
        try:
            ast.fix_missing_locations(mutated_tree)
            mut_src = ast.unparse(mutated_tree) + "\n"
            ast.parse(mut_src)
        except Exception:
            return
        counter += 1
        mutants.append(
            MutantCandidate(
                mutant_id=f"M{counter:03d}",
                file_path=file_path,
                line=line,
                mutation_type=mut_type,
                description=desc,
                mutated_source=mut_src,
            )
        )

    # Walk indexed paths to apply exactly one mutation per mutant copy.
    nodes = list(ast.walk(tree))
    for idx, node in enumerate(nodes):
        if len(mutants) >= max_mutants:
            break

        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op_type = type(node.ops[0])
            if op_type in _CMP_SWAPS:
                new_cls, desc = _CMP_SWAPS[op_type]
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                if isinstance(target, ast.Compare):
                    target.ops[0] = new_cls()
                    _emit(cloned, node.lineno, "boundary_flip", f"Flipped comparison {desc}")

        elif isinstance(node, ast.BinOp):
            op_type = type(node.op)
            if op_type in _BINOP_SWAPS:
                new_cls, desc = _BINOP_SWAPS[op_type]
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                if isinstance(target, ast.BinOp):
                    target.op = new_cls()
                    _emit(cloned, node.lineno, "operator_flip", f"Flipped operator {desc}")

        elif (
            isinstance(node, ast.Return)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, bool)
        ):
            old_val = node.value.value
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            if isinstance(target, ast.Return) and isinstance(target.value, ast.Constant):
                target.value.value = not old_val
                _emit(cloned, node.lineno, "return_flip", f"Flipped return {old_val} to {not old_val}")

        elif (
            isinstance(node, ast.If)
            and len(node.body) == 1
            and isinstance(node.body[0], ast.Raise)
            and not node.orelse
        ):
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            if isinstance(target, ast.If):
                target.body = [ast.Pass()]
                _emit(cloned, node.lineno, "guard_removed", "Removed validation raise guard")

    return mutants


class MutationTestingEngine:
    def __init__(
        self,
        settings: Settings | None = None,
        sandbox_runner: DockerSandboxRunner | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.sandbox = sandbox_runner or DockerSandboxRunner(self.settings)

    def run(
        self,
        repo_root: Path,
        target_file: str | None = None,
        max_mutants: int = 15,
    ) -> MutationTestReport:
        root = repo_root.resolve()
        source_files = _select_python_sources(root, target_file)
        all_mutants: list[MutantCandidate] = []
        for sf in source_files:
            remaining = max_mutants - len(all_mutants)
            if remaining <= 0:
                break
            rel = sf.relative_to(root).as_posix()
            src = sf.read_text(encoding="utf-8", errors="ignore")
            all_mutants.extend(generate_python_mutants(src, rel, max_mutants=remaining))

        if not all_mutants:
            return MutationTestReport(
                sandbox_mode="none",
                total_mutants=0,
                killed=0,
                survived=0,
                errors=0,
                skipped=0,
                mutation_score=0.0,
                mutants=[],
            )

        results: list[MutantResult] = []
        sandbox_mode = "unavailable"
        pytest_cmd = ["pytest", "-q", "-p", "no:cacheprovider", "--tb=no"]

        tmp_base = Path(tempfile.mkdtemp(prefix="codesentinel_mutate_"))
        try:
            work_dir = tmp_base / "repo"
            copy_repo_safely(root, work_dir)
            probe = self.sandbox.probe_docker()

            # Run baseline unmutated tests first so pre-existing failures/no-tests never score fake 100%.
            baseline = self.sandbox.run_in_sandbox(work_dir, pytest_cmd, probe_override=probe)
            sandbox_mode = baseline.sandbox_mode
            if baseline.sandbox_mode == "unavailable" or baseline.exit_code != 0 or baseline.timed_out:
                skipped_results = [
                    MutantResult(
                        mutant_id=mut.mutant_id,
                        file_path=mut.file_path,
                        line=mut.line,
                        mutation_type=mut.mutation_type,
                        description=mut.description,
                        status="SKIPPED",
                    )
                    for mut in all_mutants
                ]
                return MutationTestReport(
                    sandbox_mode=sandbox_mode,
                    total_mutants=len(skipped_results),
                    killed=0,
                    survived=0,
                    errors=0,
                    skipped=len(skipped_results),
                    mutation_score=0.0,
                    mutants=skipped_results,
                )

            for mut in all_mutants:
                target = (work_dir / mut.file_path).resolve()
                if not target.is_relative_to(work_dir.resolve()) or target.is_symlink():
                    continue
                original_bytes = target.read_bytes()
                try:
                    target.write_text(mut.mutated_source, encoding="utf-8")
                    res = self.sandbox.run_in_sandbox(work_dir, pytest_cmd, probe_override=probe)
                    sandbox_mode = res.sandbox_mode
                    if res.sandbox_mode == "unavailable":
                        status = "SKIPPED"
                    elif res.timed_out:
                        status = "ERROR"
                    elif res.exit_code != 0:
                        status = "KILLED"
                    else:
                        status = "SURVIVED"
                finally:
                    target.write_bytes(original_bytes)

                results.append(
                    MutantResult(
                        mutant_id=mut.mutant_id,
                        file_path=mut.file_path,
                        line=mut.line,
                        mutation_type=mut.mutation_type,
                        description=mut.description,
                        status=status,
                    )
                )
        finally:
            shutil.rmtree(tmp_base, ignore_errors=True)

        killed = sum(1 for r in results if r.status == "KILLED")
        survived = sum(1 for r in results if r.status == "SURVIVED")
        errors = sum(1 for r in results if r.status == "ERROR")
        skipped = sum(1 for r in results if r.status == "SKIPPED")
        denom = killed + survived
        score = round(killed / denom, 4) if denom > 0 else 0.0

        return MutationTestReport(
            sandbox_mode=sandbox_mode,
            total_mutants=len(results),
            killed=killed,
            survived=survived,
            errors=errors,
            skipped=skipped,
            mutation_score=score,
            mutants=results,
        )


def _select_python_sources(root: Path, target_file: str | None) -> list[Path]:
    if target_file:
        cand = (root / target_file).resolve()
        if cand.is_file() and cand.is_relative_to(root) and cand.suffix == ".py":
            return [cand]
        return []
    out: list[Path] = []
    for p in sorted(root.rglob("*.py")):
        rel = p.relative_to(root).as_posix()
        if any(seg in {"tests", "test", ".venv", "venv", "__pycache__", ".git"} for seg in rel.split("/")):
            continue
        if p.name.startswith("test_") or p.name.endswith("_test.py"):
            continue
        out.append(p)
    return out

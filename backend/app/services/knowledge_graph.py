"""Shared Repository Knowledge Graph — single indexed view shared across all agents.

Eliminates redundant repository re-scanning by indexing:
- Symbols (functions, classes, methods) by name and file
- Call graph (caller -> callees and callee -> callers)
- Reverse import graph
- Class inheritance relationships
- Framework registration hooks (route/task/fixture/signal decorators)
- Dynamic import files (importlib, __import__, dynamic require/import)
- API routes and database model locations
- Test-to-source file mapping
- Per-file SHA-256 content hashes and honest completeness metadata
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from app.schemas.analysis import KnowledgeGraphSummary
from app.schemas.repository import ParsedFileInfo, RepositoryContextMap, RouteEndpoint

_VALIDATION_TOKENS = ("validate", "check", "verify", "assert", "guard", "sanitize", "parse", "ensure")
_FRAMEWORK_HOOK_HINTS = (
    "app.",
    "router.",
    "route",
    "endpoint",
    "task",
    "fixture",
    "receiver",
    "signal",
    "command",
    "click.",
    "hook",
    "listener",
    "controller",
    "get(",
    "post(",
    "put(",
    "delete(",
    "patch(",
)
_DYNAMIC_IMPORT_RE = re.compile(
    r"\b(?:importlib\.import_module|__import__|import\s*\([^'\"]|require\s*\([^'\"])",
)


@dataclass
class SymbolRef:
    file: str
    name: str
    kind: str  # function | class | method
    line_start: int
    line_end: int
    class_name: str | None = None
    parameters: list[str] = field(default_factory=list)
    decorators: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)


class SharedKnowledgeGraph:
    """In-memory repository index shared by Planner, Agents, ContextBuilder, and Evidence Validator."""

    def __init__(
        self,
        context_map: RepositoryContextMap,
        file_hashes: dict[str, str] | None = None,
        repo_root: Path | None = None,
    ) -> None:
        self.context_map = context_map
        self.file_hashes: dict[str, str] = file_hashes or {}
        self.files_by_path: dict[str, ParsedFileInfo] = {}
        self.symbols_by_name: dict[str, list[SymbolRef]] = defaultdict(list)
        self.callers_by_name: dict[str, list[SymbolRef]] = defaultdict(list)
        self.callees_by_symbol: dict[str, list[str]] = defaultdict(list)
        self.imports_by_file: dict[str, list[str]] = defaultdict(list)
        self.reverse_imports: dict[str, list[str]] = defaultdict(list)
        self.subclasses_by_base: dict[str, list[str]] = defaultdict(list)
        self.routes_by_file: dict[str, list[RouteEndpoint]] = defaultdict(list)
        self.db_models: set[str] = set(context_map.db_models)
        self.tests_for_file: dict[str, list[str]] = defaultdict(list)
        self.route_handlers: set[str] = set()
        self.framework_hook_symbols: set[str] = set()
        self.dynamic_import_files: set[str] = set()
        self._call_edge_count = 0
        self._inheritance_edge_count = 0
        self._unresolved_import_count = 0
        self._build(repo_root)

    def _build(self, repo_root: Path | None) -> None:
        test_files: list[ParsedFileInfo] = []
        source_files: list[ParsedFileInfo] = []
        resolved_root = repo_root.resolve() if repo_root is not None else None
        external_deps = self.context_map.dependency_graph.external_dependencies

        # Populate import edges first so unresolved relative-import checks see real edges.
        for edge in self.context_map.dependency_graph.edges:
            self.imports_by_file[edge.source].append(edge.target)
            self.reverse_imports[edge.target].append(edge.source)

        for pf in self.context_map.files:
            self.files_by_path[pf.path] = pf
            if pf.role == "test":
                test_files.append(pf)
            elif pf.role == "source":
                source_files.append(pf)

            for fn in pf.functions:
                kind = "method" if fn.is_method else "function"
                ref = SymbolRef(
                    file=pf.path,
                    name=fn.name,
                    kind=kind,
                    line_start=fn.line_start,
                    line_end=fn.line_end,
                    class_name=fn.class_name,
                    parameters=list(fn.parameters),
                    decorators=list(fn.decorators),
                    calls=list(fn.calls),
                )
                self.symbols_by_name[fn.name].append(ref)
                if any(
                    any(hint in dec.lower() for hint in _FRAMEWORK_HOOK_HINTS)
                    for dec in fn.decorators
                ):
                    self.framework_hook_symbols.add(fn.name)
                qual = f"{pf.path}::{fn.name}"
                self.callees_by_symbol[qual].extend(fn.calls)
                for callee in fn.calls:
                    bare = callee.rsplit(".", 1)[-1]
                    self.callers_by_name[bare].append(ref)
                    self._call_edge_count += 1

            for cls in pf.classes:
                self.symbols_by_name[cls.name].append(
                    SymbolRef(
                        file=pf.path,
                        name=cls.name,
                        kind="class",
                        line_start=cls.line_start,
                        line_end=cls.line_end,
                        decorators=list(cls.decorators),
                    )
                )
                if any(
                    any(hint in dec.lower() for hint in _FRAMEWORK_HOOK_HINTS)
                    for dec in cls.decorators
                ):
                    self.framework_hook_symbols.add(cls.name)
                for base in cls.bases:
                    clean_base = base.rsplit(".", 1)[-1].split("[", 1)[0].strip()
                    if clean_base and clean_base not in {"object", "ABC", "BaseModel"}:
                        self.subclasses_by_base[clean_base].append(f"{pf.path}:{cls.name}")
                        self._inheritance_edge_count += 1

            # Count relative imports not resolved into internal graph edges.
            for imp in pf.imports:
                if imp.is_relative and not self.imports_by_file.get(pf.path):
                    self._unresolved_import_count += 1
            if pf.path in external_deps:
                # External packages are tracked separately, not counted as broken internal edges.
                pass

            if resolved_root is not None and pf.role == "source":
                target = (resolved_root / pf.path).resolve()
                if target.is_file() and target.is_relative_to(resolved_root):
                    try:
                        src = target.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        src = ""
                    if _DYNAMIC_IMPORT_RE.search(src):
                        self.dynamic_import_files.add(pf.path)

        for route in self.context_map.routes:
            self.routes_by_file[route.file].append(route)
            self.route_handlers.add(route.handler)

        for tf in test_files:
            t_stem = Path(tf.path).stem.lower()
            imported_targets = set(self.imports_by_file.get(tf.path, []))
            for sf in source_files:
                s_stem = Path(sf.path).stem.lower()
                if sf.path in imported_targets or (len(s_stem) >= 3 and s_stem in t_stem):
                    self.tests_for_file[sf.path].append(tf.path)

    def get_file(self, file_path: str) -> ParsedFileInfo | None:
        return self.files_by_path.get(file_path)

    def get_enclosing_symbol(self, file_path: str, line: int) -> SymbolRef | None:
        pf = self.files_by_path.get(file_path)
        if pf is None:
            return None
        best: SymbolRef | None = None
        for fn in pf.functions:
            if fn.line_start <= line <= fn.line_end and (
                best is None or (fn.line_end - fn.line_start) < (best.line_end - best.line_start)
            ):
                best = SymbolRef(
                    file=file_path,
                    name=fn.name,
                    kind="method" if fn.is_method else "function",
                    line_start=fn.line_start,
                    line_end=fn.line_end,
                    class_name=fn.class_name,
                    parameters=list(fn.parameters),
                    decorators=list(fn.decorators),
                    calls=list(fn.calls),
                )
        return best

    def get_callers(self, symbol_name: str) -> list[SymbolRef]:
        bare = symbol_name.rsplit(".", 1)[-1]
        return list(self.callers_by_name.get(bare, []))

    def get_transitive_dependents(self, changed_files: set[str], max_depth: int = 3) -> set[str]:
        """Return all files that directly or transitively import any file in `changed_files`."""
        visited: set[str] = set(changed_files)
        frontier: set[str] = set(changed_files)
        for _ in range(max_depth):
            nxt: set[str] = set()
            for f in frontier:
                for dep in self.reverse_imports.get(f, []):
                    if dep not in visited:
                        visited.add(dep)
                        nxt.add(dep)
            if not nxt:
                break
            frontier = nxt
        return visited

    def has_upstream_validation_caller(self, file_path: str, line: int) -> tuple[bool, list[str]]:
        enclosing = self.get_enclosing_symbol(file_path, line)
        if enclosing is None:
            return False, []
        callers = self.get_callers(enclosing.name)
        evidence_callers: list[str] = []
        for caller in callers:
            if caller.file == file_path and caller.name == enclosing.name:
                continue
            caller_text = " ".join([caller.name, *caller.calls]).lower()
            if any(tok in caller_text for tok in _VALIDATION_TOKENS):
                evidence_callers.append(f"{caller.file}:{caller.name}")
        return bool(evidence_callers), evidence_callers[:5]

    def is_referenced_externally(self, file_path: str, symbol_name: str) -> bool:
        """True if symbol is called cross-file, exported, route-bound, subclassed, or a framework hook."""
        if symbol_name in self.route_handlers or symbol_name in self.framework_hook_symbols:
            return True
        if symbol_name in self.subclasses_by_base:
            return True
        if any(c.file != file_path for c in self.get_callers(symbol_name)):
            return True
        pf = self.files_by_path.get(file_path)
        return bool(pf and symbol_name in pf.exports)

    def get_related_files(self, file_path: str, limit: int = 6) -> list[str]:
        related: list[str] = []
        for candidate in (
            *self.imports_by_file.get(file_path, []),
            *self.reverse_imports.get(file_path, []),
            *self.tests_for_file.get(file_path, []),
        ):
            if candidate != file_path and candidate not in related:
                related.append(candidate)
            if len(related) >= limit:
                break
        return related

    def summarize(self) -> KnowledgeGraphSummary:
        total_symbols = sum(len(v) for v in self.symbols_by_name.values())
        caveats: list[str] = []
        if self.dynamic_import_files:
            caveats.append(f"{len(self.dynamic_import_files)} file(s) use dynamic imports")
        if self._unresolved_import_count:
            caveats.append(f"{self._unresolved_import_count} relative import(s) unresolved")
        note = (
            "Partial static resolution: " + "; ".join(caveats) + "."
            if caveats
            else "Static AST/Tree-sitter resolution complete for indexed languages (reflection/runtime wiring may still exist)."
        )
        return KnowledgeGraphSummary(
            total_symbols=total_symbols,
            indexed_files=len(self.files_by_path),
            call_edges=self._call_edge_count,
            import_edges=len(self.context_map.dependency_graph.edges),
            inheritance_edges=self._inheritance_edge_count,
            circular_dependencies=len(self.context_map.dependency_graph.circular_dependencies),
            route_count=len(self.context_map.routes),
            db_model_count=len(self.db_models),
            test_mapped_files=len(self.tests_for_file),
            framework_hook_symbols=len(self.framework_hook_symbols),
            dynamic_import_files=len(self.dynamic_import_files),
            unresolved_imports=self._unresolved_import_count,
            completeness_note=note,
        )

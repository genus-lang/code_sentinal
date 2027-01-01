"""Stage 4 dependency graph builder across Python and JS/TS modules.

Resolves internal file-to-file imports, tracks external dependencies per file,
and detects circular dependency cycles.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath

from app.schemas.repository import DependencyEdge, DependencyGraph, ParsedFileInfo

JS_TS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")


def _build_python_module_index(file_paths: set[str]) -> dict[str, str]:
    """Map dotted module names to repository-relative POSIX file paths."""
    index: dict[str, str] = {}
    for fp in sorted(file_paths):
        if not fp.endswith(".py"):
            continue
        p = PurePosixPath(fp)
        parts = list(p.parts)
        stem = p.stem
        mod_parts = parts[:-1] if stem == "__init__" else [*parts[:-1], stem]
        if mod_parts:
            index[".".join(mod_parts)] = fp
            # Also support src-layout or app-layout relative roots (e.g. backend/app/foo.py -> app.foo)
            for start in range(1, len(mod_parts)):
                sub = ".".join(mod_parts[start:])
                index.setdefault(sub, fp)
    return index


def _resolve_python_import(
    source_file: str,
    module: str | None,
    names: list[str],
    is_relative: bool,
    level: int,
    py_index: dict[str, str],
    all_files: set[str],
) -> tuple[list[str], str | None]:
    """Return (resolved_internal_paths, external_package_name_if_unresolved)."""
    resolved: list[str] = []
    if is_relative:
        parent = PurePosixPath(source_file).parent
        for _ in range(max(level - 1, 0)):
            parent = parent.parent
        base_parts = list(parent.parts) if str(parent) != "." else []
        candidates: list[str] = []
        if module:
            mod_parts = module.split(".")
            rel = "/".join(base_parts + mod_parts)
            candidates.extend([f"{rel}.py", f"{rel}/__init__.py"])
        else:
            for name in names:
                if name == "*":
                    continue
                rel = "/".join([*base_parts, name])
                candidates.extend([f"{rel}.py", f"{rel}/__init__.py"])
        resolved.extend(cand for cand in candidates if cand in all_files and cand != source_file)
        return resolved, None

    if not module:
        return [], None

    if module in py_index:
        return [py_index[module]], None

    # Handle `from pkg.sub import module_name`
    for name in names:
        dotted = f"{module}.{name}"
        if dotted in py_index:
            resolved.append(py_index[dotted])
    if resolved:
        return resolved, None

    top_level = module.split(".")[0]
    return [], top_level


def _resolve_js_ts_import(
    source_file: str,
    module: str | None,
    all_files: set[str],
) -> tuple[str | None, str | None]:
    if not module:
        return None, None
    if module.startswith("."):
        base = PurePosixPath(source_file).parent.joinpath(module)
        # Normalize .. and . segments in pure POSIX path.
        parts: list[str] = []
        for part in base.parts:
            if part == ".":
                continue
            if part == "..":
                if not parts:
                    return None, None
                parts.pop()
            else:
                parts.append(part)
        normalized = "/".join(parts)
        candidates = [normalized]
        candidates.extend(f"{normalized}{ext}" for ext in JS_TS_EXTENSIONS)
        candidates.extend(f"{normalized}/index{ext}" for ext in JS_TS_EXTENSIONS)
        for cand in candidates:
            if cand in all_files and cand != source_file:
                return cand, None
        return None, None

    # Scoped package @scope/pkg vs regular pkg/subpath
    if module.startswith("@"):
        parts = module.split("/")
        pkg = "/".join(parts[:2]) if len(parts) >= 2 else module
    else:
        pkg = module.split("/")[0]
    return None, pkg


def _detect_cycles(adj: dict[str, set[str]]) -> list[list[str]]:
    """Find simple directed cycles using DFS (capped to avoid explosion on huge graphs)."""
    cycles: list[list[str]] = []
    seen_signatures: set[tuple[str, ...]] = set()
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []

    def dfs(node: str) -> None:
        if len(cycles) >= 20:
            return
        state[node] = 1
        stack.append(node)
        for nxt in sorted(adj.get(node, ())):
            st = state.get(nxt, 0)
            if st == 0:
                dfs(nxt)
            elif st == 1 and nxt in stack:
                idx = stack.index(nxt)
                cycle = [*stack[idx:], nxt]
                sig = tuple(sorted(cycle[:-1]))
                if sig not in seen_signatures:
                    seen_signatures.add(sig)
                    cycles.append(cycle)
        stack.pop()
        state[node] = 2

    for n in sorted(adj.keys()):
        if state.get(n, 0) == 0:
            dfs(n)
    return cycles


def build_dependency_graph(parsed_files: list[ParsedFileInfo]) -> DependencyGraph:
    all_files = {f.path for f in parsed_files}
    py_index = _build_python_module_index(all_files)

    edge_map: dict[tuple[str, str], set[str]] = defaultdict(set)
    adj: dict[str, set[str]] = defaultdict(set)
    external_deps: dict[str, set[str]] = defaultdict(set)

    for pf in parsed_files:
        for imp in pf.imports:
            if pf.language == "python":
                targets, ext = _resolve_python_import(
                    pf.path,
                    imp.module,
                    imp.names,
                    imp.is_relative,
                    imp.level,
                    py_index,
                    all_files,
                )
                for target in targets:
                    edge_map[(pf.path, target)].update(imp.names)
                    adj[pf.path].add(target)
                if ext:
                    external_deps[pf.path].add(ext)
            elif pf.language in {"javascript", "typescript", "tsx"}:
                target, ext = _resolve_js_ts_import(pf.path, imp.module, all_files)
                if target:
                    edge_map[(pf.path, target)].update(imp.names)
                    adj[pf.path].add(target)
                if ext:
                    external_deps[pf.path].add(ext)

    edges = [
        DependencyEdge(
            source=src,
            target=tgt,
            imported_names=sorted(names),
        )
        for (src, tgt), names in sorted(edge_map.items())
    ]

    return DependencyGraph(
        nodes=sorted(all_files),
        edges=edges,
        external_dependencies={k: sorted(v) for k, v in sorted(external_deps.items())},
        circular_dependencies=_detect_cycles(adj),
    )

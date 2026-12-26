"""Python AST analyzer for Stage 2 & Stage 3 code understanding.

Extracts imports, functions, async functions, classes, methods, inheritance,
decorators, top-level variables, call expressions, FastAPI/Flask route decorators,
SQLAlchemy/Pydantic model hints, and syntax errors deterministically.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from app.schemas.repository import (
    ClassSymbol,
    FunctionSymbol,
    ImportSymbol,
    RouteEndpoint,
    SyntaxIssue,
)

HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "options", "head", "route", "api_route"})
DB_BASE_HINTS = frozenset({"Base", "DeclarativeBase", "Model", "db.Model", "Document"})


@dataclass
class PythonParseResult:
    imports: list[ImportSymbol] = field(default_factory=list)
    functions: list[FunctionSymbol] = field(default_factory=list)
    classes: list[ClassSymbol] = field(default_factory=list)
    variables: list[str] = field(default_factory=list)
    exports: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    routes: list[RouteEndpoint] = field(default_factory=list)
    db_models: list[str] = field(default_factory=list)
    syntax_errors: list[SyntaxIssue] = field(default_factory=list)


def _unparse_safe(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _call_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return None


def _collect_calls(node: ast.AST) -> list[str]:
    seen: list[str] = []
    seen_set: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            name = _call_name(child.func)
            if name and name not in seen_set:
                seen_set.add(name)
                seen.append(name)
    return seen


def _extract_route(decorator: ast.AST, file_path: str, handler_name: str, line: int) -> RouteEndpoint | None:
    if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
        return None
    method = decorator.func.attr.lower()
    if method not in HTTP_METHODS:
        return None
    route_path = ""
    if decorator.args and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str):
        route_path = decorator.args[0].value
    if not route_path:
        return None
    return RouteEndpoint(
        file=file_path,
        line=line,
        method=method.upper() if method != "api_route" else "ANY",
        path=route_path,
        handler=handler_name,
    )


def _extract_function(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    file_path: str,
    class_name: str | None = None,
) -> tuple[FunctionSymbol, list[RouteEndpoint]]:
    params = [arg.arg for arg in node.args.posonlyargs]
    params += [arg.arg for arg in node.args.args]
    if node.args.vararg:
        params.append(f"*{node.args.vararg.arg}")
    params += [arg.arg for arg in node.args.kwonlyargs]
    if node.args.kwarg:
        params.append(f"**{node.args.kwarg.arg}")

    decorators = [_unparse_safe(d) for d in node.decorator_list]
    routes: list[RouteEndpoint] = []
    if class_name is None:
        for d in node.decorator_list:
            route = _extract_route(d, file_path, node.name, node.lineno)
            if route:
                routes.append(route)

    symbol = FunctionSymbol(
        name=node.name,
        line_start=node.lineno,
        line_end=node.end_lineno or node.lineno,
        parameters=params,
        decorators=decorators,
        is_async=isinstance(node, ast.AsyncFunctionDef),
        is_method=class_name is not None,
        class_name=class_name,
        calls=_collect_calls(node),
        return_annotation=_unparse_safe(node.returns) or None,
    )
    return symbol, routes


def analyze_python_source(source: str, file_path: str) -> PythonParseResult:
    result = PythonParseResult()
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        result.syntax_errors.append(
            SyntaxIssue(
                line=exc.lineno or 1,
                column=exc.offset or 0,
                message=exc.msg or "Invalid Python syntax",
            )
        )
        return result

    all_calls: list[str] = []
    all_calls_set: set[str] = set()

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                result.imports.append(
                    ImportSymbol(
                        module=alias.name,
                        names=[alias.asname or alias.name],
                        line=node.lineno,
                        is_relative=False,
                        level=0,
                    )
                )
        elif isinstance(node, ast.ImportFrom):
            result.imports.append(
                ImportSymbol(
                    module=node.module,
                    names=[alias.name for alias in node.names],
                    line=node.lineno,
                    is_relative=node.level > 0,
                    level=node.level,
                )
            )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn, routes = _extract_function(node, file_path)
            result.functions.append(fn)
            result.routes.extend(routes)
            for c in fn.calls:
                if c not in all_calls_set:
                    all_calls_set.add(c)
                    all_calls.append(c)
        elif isinstance(node, ast.ClassDef):
            bases = [_unparse_safe(b) for b in node.bases]
            decorators = [_unparse_safe(d) for d in node.decorator_list]
            methods: list[str] = []
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    m_sym, _ = _extract_function(item, file_path, class_name=node.name)
                    result.functions.append(m_sym)
                    methods.append(item.name)
                    for c in m_sym.calls:
                        if c not in all_calls_set:
                            all_calls_set.add(c)
                            all_calls.append(c)
            result.classes.append(
                ClassSymbol(
                    name=node.name,
                    line_start=node.lineno,
                    line_end=node.end_lineno or node.lineno,
                    bases=bases,
                    decorators=decorators,
                    methods=methods,
                )
            )
            if any(base.split(".")[-1] in DB_BASE_HINTS or base in DB_BASE_HINTS for base in bases):
                result.db_models.append(f"{file_path}:{node.name}")
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    result.variables.append(target.id)
                    if target.id == "__all__" and isinstance(node.value, (ast.List, ast.Tuple)):
                        result.exports = [
                            elt.value
                            for elt in node.value.elts
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                        ]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            result.variables.append(node.target.id)

    # Also capture top-level calls (e.g., app = FastAPI(), uvicorn.run(...))
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for c in _collect_calls(node):
                if c not in all_calls_set:
                    all_calls_set.add(c)
                    all_calls.append(c)

    result.calls = all_calls
    return result

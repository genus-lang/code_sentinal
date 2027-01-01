"""Tree-sitter multi-language analyzer (JS/TS/TSX/Python fallback).

Uses native tree-sitter grammars when installed to build concrete syntax trees
and extract imports, functions, classes, exports, calls, Express routes, and syntax errors.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field

from app.schemas.repository import (
    ClassSymbol,
    FunctionSymbol,
    ImportSymbol,
    RouteEndpoint,
    SyntaxIssue,
)

try:
    from tree_sitter import Language, Parser
    import tree_sitter_javascript as ts_js
    import tree_sitter_typescript as ts_ts

    _TREE_SITTER_AVAILABLE = True
except Exception:  # pragma: no cover - optional runtime dependency fallback
    _TREE_SITTER_AVAILABLE = False
    Language = None  # type: ignore[assignment]
    Parser = None  # type: ignore[assignment]


@dataclass
class TreeSitterParseResult:
    parser_used: str = "none"
    imports: list[ImportSymbol] = field(default_factory=list)
    functions: list[FunctionSymbol] = field(default_factory=list)
    classes: list[ClassSymbol] = field(default_factory=list)
    variables: list[str] = field(default_factory=list)
    exports: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    routes: list[RouteEndpoint] = field(default_factory=list)
    syntax_errors: list[SyntaxIssue] = field(default_factory=list)


_LANGUAGE_CACHE: dict[str, object] = {}
_THREAD_PARSERS = threading.local()


def _get_parser(language: str):
    if not _TREE_SITTER_AVAILABLE:
        return None
    cache: dict[str, object] = getattr(_THREAD_PARSERS, "parsers", None) or {}
    if language in cache:
        return cache[language]
    try:
        lang = _LANGUAGE_CACHE.get(language)
        if lang is None:
            if language == "javascript":
                lang = Language(ts_js.language())
            elif language == "typescript":
                lang = Language(ts_ts.language_typescript())
            elif language == "tsx":
                lang = Language(ts_ts.language_tsx())
            else:
                return None
            _LANGUAGE_CACHE[language] = lang
        parser = Parser(lang)
        cache[language] = parser
        _THREAD_PARSERS.parsers = cache
        return parser
    except Exception:
        return None


def _node_text(node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _strip_quotes(text: str) -> str:
    return text.strip().strip("'\"`")


def _walk(node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _extract_js_ts_routes(source: str, file_path: str) -> list[RouteEndpoint]:
    routes: list[RouteEndpoint] = []
    pattern = re.compile(
        r"\b(?:app|router)\.(get|post|put|delete|patch)\(\s*['\"]([^'\"]+)['\"]",
        re.IGNORECASE,
    )
    for idx, line in enumerate(source.splitlines(), start=1):
        routes.extend(
            RouteEndpoint(
                file=file_path,
                line=idx,
                method=match.group(1).upper(),
                path=match.group(2),
                handler="anonymous",
            )
            for match in pattern.finditer(line)
        )
    return routes


def _is_jsx_bare_ampersand_error(node, language: str, source_bytes: bytes) -> bool:
    """Ignore tree-sitter's strict HTML-entity quirk for valid bare '&' in TSX/JSX.

    TypeScript, SWC, esbuild, Babel, Vite, and Next.js all accept unescaped '&' inside
    JSX text (e.g., `<h1>Terms & Conditions</h1>`) and quoted JSX attribute strings
    (e.g., `<img src="https://example.com?a=1&b=2" />`), whereas tree-sitter emits an
    ERROR node starting at '&'. Real syntax errors are never suppressed.
    """
    if language not in {"tsx", "javascript"} or node.parent is None:
        return False
    parent_type = node.parent.type
    grandparent_type = node.parent.parent.type if node.parent.parent is not None else None
    in_jsx_text = parent_type in {"jsx_element", "jsx_fragment"}
    in_jsx_attr_string = parent_type == "string" and grandparent_type == "jsx_attribute"
    if not (in_jsx_text or in_jsx_attr_string):
        return False
    err_text = _node_text(node, source_bytes)
    if not err_text.startswith("&"):
        return False
    # If the span contains JSX/expression delimiters, a genuine syntax error may be inside it.
    return not any(ch in err_text for ch in ("<", ">", "{", "}"))


def _is_jsx_keyword_attr_error(node, language: str, source_bytes: bytes) -> bool:
    """Ignore tree-sitter-javascript quirk on valid JSX/SVG attributes named after JS keywords (e.g., `in="SourceGraphic"`).

    Tree-sitter emits two ERROR nodes inside the JSX opening/self-closing tag: `in="` (or `for="`)
    and the closing quote `"`.
    """
    if language not in {"tsx", "javascript"} or node.parent is None:
        return False
    if node.parent.type not in {"jsx_opening_element", "jsx_self_closing_element"}:
        return False
    err_text = _node_text(node, source_bytes).strip()
    if re.fullmatch(r"""(?:in|for|default|class)\s*=\s*(?:["']|"[^"]*"|'[^']*'|\{[^}<>]+\})""", err_text):
        return True
    if err_text.startswith(('"', "'")) and not any(ch in err_text for ch in ("<", ">", "{", "}")):
        parent_text = _node_text(node.parent, source_bytes)
        return bool(re.search(r"""\b(?:in|for|default|class)\s*=\s*["']""", parent_text))
    return False


def analyze_js_ts_source(source: str, file_path: str, language: str) -> TreeSitterParseResult:
    """Analyze JavaScript, TypeScript, or TSX source via Tree-sitter."""
    result = TreeSitterParseResult()
    parser = _get_parser(language)
    if parser is None:
        return _fallback_regex_js_ts(source, file_path)

    result.parser_used = "tree_sitter"
    source_bytes = source.encode("utf-8", errors="ignore")
    tree = parser.parse(source_bytes)
    root = tree.root_node

    seen_calls: set[str] = set()
    for node in _walk(root):
        if node.type == "ERROR":
            if _is_jsx_bare_ampersand_error(node, language, source_bytes):
                continue
            if _is_jsx_keyword_attr_error(node, language, source_bytes):
                continue
            result.syntax_errors.append(
                SyntaxIssue(
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    message="Syntax error detected by Tree-sitter",
                )
            )
        elif node.type == "import_statement":
            text = _node_text(node, source_bytes)
            src_node = node.child_by_field_name("source")
            module = _strip_quotes(_node_text(src_node, source_bytes)) if src_node else None
            names: list[str] = []
            named = re.search(r"\{([^}]+)\}", text)
            if named:
                # Strip inline TS `type ` modifier and use local alias (`type Foo as Bar` -> `Bar`).
                for raw_item in named.group(1).split(","):
                    cleaned = re.sub(r"^\s*type\s+", "", raw_item.strip())
                    if not cleaned:
                        continue
                    bound = re.split(r"\s+as\s+", cleaned)[-1].strip()
                    if bound:
                        names.append(bound)
            default_match = re.match(r"import\s+([A-Za-z_$][\w$]*)", text)
            if default_match and default_match.group(1) not in {"type"}:
                names.append(default_match.group(1))
            if module:
                result.imports.append(
                    ImportSymbol(
                        module=module,
                        names=names,
                        line=node.start_point[0] + 1,
                        is_relative=module.startswith("."),
                    )
                )
        elif node.type in {"function_declaration", "generator_function_declaration"}:
            name_node = node.child_by_field_name("name")
            name = _node_text(name_node, source_bytes) if name_node else "anonymous"
            params_node = node.child_by_field_name("parameters")
            params = _extract_params(params_node, source_bytes) if params_node else []
            text_prefix = _node_text(node, source_bytes)[:12]
            result.functions.append(
                FunctionSymbol(
                    name=name,
                    line_start=node.start_point[0] + 1,
                    line_end=node.end_point[0] + 1,
                    parameters=params,
                    is_async=text_prefix.lstrip().startswith("async"),
                )
            )
        elif node.type == "class_declaration":
            name_node = node.child_by_field_name("name")
            if name_node:
                methods: list[str] = []
                body = node.child_by_field_name("body")
                if body:
                    for member in body.children:
                        if member.type == "method_definition":
                            m_name = member.child_by_field_name("name")
                            if m_name:
                                methods.append(_node_text(m_name, source_bytes))
                result.classes.append(
                    ClassSymbol(
                        name=_node_text(name_node, source_bytes),
                        line_start=node.start_point[0] + 1,
                        line_end=node.end_point[0] + 1,
                        methods=methods,
                    )
                )
        elif node.type == "lexical_declaration" and node.parent and node.parent.type in {"program", "export_statement"}:
            for decl in node.children:
                if decl.type == "variable_declarator":
                    var_name = decl.child_by_field_name("name")
                    val = decl.child_by_field_name("value")
                    if var_name:
                        v_text = _node_text(var_name, source_bytes)
                        result.variables.append(v_text)
                        if val and val.type == "arrow_function":
                            p_node = val.child_by_field_name("parameters")
                            result.functions.append(
                                FunctionSymbol(
                                    name=v_text,
                                    line_start=decl.start_point[0] + 1,
                                    line_end=decl.end_point[0] + 1,
                                    parameters=_extract_params(p_node, source_bytes) if p_node else [],
                                    is_async=_node_text(val, source_bytes).lstrip().startswith("async"),
                                )
                            )
        elif node.type == "export_statement":
            text = _node_text(node, source_bytes)
            m = re.search(r"export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|var)\s+([A-Za-z_$][\w$]*)", text)
            if m:
                result.exports.append(m.group(1))
        elif node.type == "call_expression":
            fn_node = node.child_by_field_name("function")
            if fn_node:
                call = _node_text(fn_node, source_bytes)
                if call and len(call) < 80 and call not in seen_calls:
                    seen_calls.add(call)
                    result.calls.append(call)
                # Detect static CommonJS require("./foo") only — ignore dynamic require(varName).
                if call == "require":
                    args = node.child_by_field_name("arguments")
                    if args and args.named_children:
                        arg0 = args.named_children[0]
                        if arg0.type == "string":
                            first_arg = _strip_quotes(_node_text(arg0, source_bytes))
                            if first_arg:
                                result.imports.append(
                                    ImportSymbol(
                                        module=first_arg,
                                        names=[],
                                        line=node.start_point[0] + 1,
                                        is_relative=first_arg.startswith("."),
                                    )
                                )

    result.routes = _extract_js_ts_routes(source, file_path)
    return result


def _extract_params(params_node, source_bytes: bytes) -> list[str]:
    text = _node_text(params_node, source_bytes).strip().strip("()")
    if not text:
        return []
    return [part.strip().split(":")[0].split("=")[0].strip() for part in text.split(",") if part.strip()]


def _fallback_regex_js_ts(source: str, file_path: str) -> TreeSitterParseResult:
    """Minimal fallback when Tree-sitter native bindings are unavailable."""
    result = TreeSitterParseResult(parser_used="regex_fallback")
    for idx, line in enumerate(source.splitlines(), start=1):
        imp = re.match(r"^\s*import\s+.*from\s+['\"]([^'\"]+)['\"]", line)
        if imp:
            mod = imp.group(1)
            result.imports.append(
                ImportSymbol(module=mod, line=idx, is_relative=mod.startswith("."))
            )
        fn = re.match(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)", line)
        if fn:
            params = [p.strip().split(":")[0].strip() for p in fn.group(2).split(",") if p.strip()]
            result.functions.append(
                FunctionSymbol(name=fn.group(1), line_start=idx, line_end=idx, parameters=params)
            )
        cls = re.match(r"^\s*(?:export\s+)?class\s+([A-Za-z_$][\w$]*)", line)
        if cls:
            result.classes.append(ClassSymbol(name=cls.group(1), line_start=idx, line_end=idx))
    result.routes = _extract_js_ts_routes(source, file_path)
    return result

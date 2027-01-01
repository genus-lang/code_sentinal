"""Pydantic schemas for repository intake and code-understanding context maps."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

FileRole = Literal["source", "test", "config", "dependency", "doc", "build", "other"]


class ConnectRepositoryRequest(BaseModel):
    repository_url: str = Field(min_length=3, max_length=600)
    branch: str | None = Field(default=None, max_length=120)
    repository_name: str | None = Field(default=None, max_length=200)


class ImportSymbol(BaseModel):
    module: str | None = None
    names: list[str] = Field(default_factory=list)
    line: int = 1
    is_relative: bool = False
    level: int = 0


class FunctionSymbol(BaseModel):
    name: str
    line_start: int
    line_end: int
    parameters: list[str] = Field(default_factory=list)
    decorators: list[str] = Field(default_factory=list)
    is_async: bool = False
    is_method: bool = False
    class_name: str | None = None
    calls: list[str] = Field(default_factory=list)
    return_annotation: str | None = None


class ClassSymbol(BaseModel):
    name: str
    line_start: int
    line_end: int
    bases: list[str] = Field(default_factory=list)
    decorators: list[str] = Field(default_factory=list)
    methods: list[str] = Field(default_factory=list)


class SyntaxIssue(BaseModel):
    line: int
    column: int = 0
    message: str


class ParsedFileInfo(BaseModel):
    path: str
    role: FileRole
    language: str
    size_bytes: int
    line_count: int
    eligible_for_analysis: bool = True
    classification_reason: str = ""
    parser_used: str = "none"  # python_ast | tree_sitter | none
    imports: list[ImportSymbol] = Field(default_factory=list)
    functions: list[FunctionSymbol] = Field(default_factory=list)
    classes: list[ClassSymbol] = Field(default_factory=list)
    variables: list[str] = Field(default_factory=list)
    exports: list[str] = Field(default_factory=list)
    calls: list[str] = Field(default_factory=list)
    syntax_errors: list[SyntaxIssue] = Field(default_factory=list)


class ManifestSummary(BaseModel):
    file_path: str
    kind: str  # package.json | requirements.txt | pyproject.toml | Cargo.toml | go.mod | Dockerfile | ...
    dependencies: list[str] = Field(default_factory=list)
    dev_dependencies: list[str] = Field(default_factory=list)
    peer_dependencies: list[str] = Field(default_factory=list)
    optional_dependencies: list[str] = Field(default_factory=list)
    metadata: dict[str, str] = Field(default_factory=dict)


class RouteEndpoint(BaseModel):
    file: str
    line: int
    method: str
    path: str
    handler: str


class DependencyEdge(BaseModel):
    source: str
    target: str
    imported_names: list[str] = Field(default_factory=list)


class DependencyGraph(BaseModel):
    nodes: list[str] = Field(default_factory=list)
    edges: list[DependencyEdge] = Field(default_factory=list)
    external_dependencies: dict[str, list[str]] = Field(default_factory=dict)
    circular_dependencies: list[list[str]] = Field(default_factory=list)


CONTEXT_MAP_VERSION = 3


class RepositoryContextMap(BaseModel):
    context_version: int = CONTEXT_MAP_VERSION
    repository_name: str
    root_path: str
    total_files: int
    skipped_files: int = 0
    skipped_secret_files: list[str] = Field(default_factory=list)
    excluded_non_code_files: list[str] = Field(default_factory=list)
    primary_language: str | None = None
    languages: dict[str, int] = Field(default_factory=dict)
    frameworks: list[str] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    test_directories: list[str] = Field(default_factory=list)
    routes: list[RouteEndpoint] = Field(default_factory=list)
    db_models: list[str] = Field(default_factory=list)
    manifests: list[ManifestSummary] = Field(default_factory=list)
    files: list[ParsedFileInfo] = Field(default_factory=list)
    dependency_graph: DependencyGraph = Field(default_factory=DependencyGraph)


class RepositoryResponse(BaseModel):
    id: str
    repository_name: str
    repository_url: str | None = None
    source_type: str
    default_branch: str
    language: str | None = None
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    total_files: int = 0
    created_at: datetime

    model_config = {"from_attributes": True}


class RepositoryDetailResponse(RepositoryResponse):
    context_map: RepositoryContextMap | None = None

# CodeSentinel AI

AI-Powered Autonomous Code Review, Bug Detection & Intelligent Refactoring Agent.

## Core Design Principle
Never modify a user's original repository directly. Always create an isolated working copy, generate a patch, validate it in a sandbox, and require human approval before applying changes or opening a pull request.

## Monorepo Structure

```text
codesentinel-ai/
├── apps/
│   └── web/                      # Next.js + TypeScript + Tailwind dashboard (Phase 10)
├── backend/
│   ├── app/
│   │   ├── api/routes/           # FastAPI REST & SSE/WebSocket endpoints
│   │   ├── core/                 # Config, security guards, logging
│   │   ├── database/             # SQLAlchemy engine & session management
│   │   ├── models/               # ORM models (8 core PostgreSQL-ready tables)
│   │   ├── schemas/              # Pydantic v2 API & standardized Finding schemas
│   │   ├── services/             # Repository intake & orchestration services
│   │   ├── agents/               # Specialized agents (Repository, Bug, Security, Dead Code, etc.)
│   │   ├── analyzers/            # AST, Tree-sitter, static, dependency & security analyzers
│   │   ├── sandbox/              # Isolated Docker execution (Phase 7)
│   │   ├── github/               # GitHub API / PR integration (Phase 9)
│   │   ├── evaluation/           # Evaluation harness & mutation testing (Phase 8)
│   │   ├── workers/              # Celery background jobs
│   │   └── main.py               # FastAPI entrypoint
│   ├── tests/                    # pytest test suite & fixtures
│   ├── requirements.txt
│   └── Dockerfile
├── benchmark/                    # Ground-truth benchmark suite (Phase 8)
│   ├── repositories/
│   ├── seeded_bugs/
│   ├── expected_findings/
│   └── reports/
├── docker/                       # docker-compose & hardened sandbox image
├── docs/                         # Architecture & phase documentation
└── storage/repos/                # Isolated working copies (gitignored)
```

## Implementation Phases

| Phase | Scope | Status |
|---|---|---|
| Phase 1 | Repository intake, security guards, AST/Tree-sitter parsing, dependency graph, Repository Understanding Agent & FastAPI foundation | Implemented |
| Phase 2 | Static analysis, linting & deterministic bug detection | Implemented |
| Phase 3 | LLM-powered contextual code review & AI-Generated Code Quality Auditor | Implemented |
| Phase 4 | Dead code & unnecessary code removal agent | Implemented |
| Phase 5 | Security auditing agent (Semgrep/Bandit/secret/dependency scanning) | Implemented |
| Phase 6 | Patch generation & refactoring agent | Implemented |
| Phase 7 | Hardened Docker sandbox & automated patch validation | Implemented |
| Phase 8 | Benchmarking suite (Precision, Recall, F1, mutation testing) | Implemented |
| Phase 9 | GitHub integration & automated PR creation | Implemented |
| Phase 10 | Next.js developer dashboard | Implemented |
| Phase 11 | Repository Profiler, Shared Knowledge Graph, Analysis Planner, Evidence Validator, Quick/Deep/Enterprise modes, model routing & SHA-256 caching | Implemented |
| Phase 12 | Separated confidence/corroboration/verification, security non-suppression, `EXTERNALLY_REFERENCED` protection, dependency-aware cache, failure-isolated waves, language capability matrix & `/reliability` dashboard | Implemented |

## Quickstart

### 1. Backend (FastAPI)

```powershell
cd D:\dev\AI_ML\codesentinal
python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

### 2. Frontend (Next.js)

```powershell
cd D:\dev\AI_ML\codesentinal
npm --prefix apps/web run build
npm --prefix apps/web run start
```

### 3. Docker Sandbox Image (Required for Isolated Patch Validation)

```powershell
cd D:\dev\AI_ML\codesentinal
docker build -f docker/sandbox.Dockerfile -t codesentinel-sandbox:latest .
```

### 4. Tests & Lint

```powershell
backend\.venv\Scripts\python.exe -m pytest backend/tests -q
backend\.venv\Scripts\python.exe -m ruff check backend
npm --prefix apps/web run typecheck
```

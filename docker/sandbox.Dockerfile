# Hardened isolated execution sandbox for CodeSentinel AI (Phase 7)
#
# Production Security Note:
# Ordinary Docker containers should not be treated as a perfect security boundary
# for hostile arbitrary code. For multi-tenant public deployments, run this image
# under gVisor (--runtime=runsc) or microVM isolation (e.g., Firecracker).

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp

# Preinstall minimal verification tools so the container runs fully offline (--network none).
RUN pip install --no-cache-dir \
    "pytest>=8.3.0" \
    "ruff>=0.8.0" \
    "bandit>=1.7.10"

# Fixed non-root user (UID/GID 10001) matching docker_runner --user flag.
RUN groupadd --gid 10001 sandbox \
    && useradd --uid 10001 --gid 10001 --home-dir /tmp --no-create-home --shell /usr/sbin/nologin sandbox

WORKDIR /workspace
USER 10001:10001

CMD ["python", "--version"]

# One image for every core service; the Helm chart picks the app per Deployment.
FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /bin/uv
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY packages packages
COPY services services
RUN uv sync --frozen --no-dev --all-packages

FROM python:3.13-slim
RUN useradd --uid 10001 --create-home conclave
COPY --from=build --chown=conclave /app /app
WORKDIR /app
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1
USER 10001
EXPOSE 8080
CMD ["uvicorn", "session_svc.app:app", "--host", "0.0.0.0", "--port", "8080"]

# SPDX-License-Identifier: Apache-2.0
FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.13.9 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY twincore twincore
COPY services services
COPY due due
RUN uv sync --locked --no-dev
USER 10001:10001
ENTRYPOINT ["/app/.venv/bin/python", "-I", "-B", "-m", "due.confidential"]

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

LABEL org.opencontainers.image.title="RemMap"       org.opencontainers.image.description="Unified AI, MCP, Agentic & Snowflake Security CLI"       org.opencontainers.image.url="https://remmap.com"       org.opencontainers.image.source="https://github.com/remmapai/remmap"       org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY .github/requirements/docker.txt ./.github/requirements/docker.txt

RUN python -m pip install --no-cache-dir --require-hashes -r .github/requirements/docker.txt \
    && python -m pip install --no-cache-dir --no-deps --no-build-isolation .     && useradd --create-home --uid 10001 remmap

USER remmap
WORKDIR /workspace

ENTRYPOINT ["remmap"]
CMD ["--help"]

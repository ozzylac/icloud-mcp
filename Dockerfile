FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.ozzylac/icloud-mcp" \
      org.opencontainers.image.title="icloud-mcp" \
      org.opencontainers.image.description="Self-hosted remote MCP server for iCloud calendar, mail and contacts, secured with OAuth + TOTP" \
      org.opencontainers.image.source="https://github.com/ozzylac/icloud-mcp" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    STATE_DIR=/data \
    HOST=0.0.0.0 \
    PORT=8765

RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin app \
    && mkdir -p /data && chown app:app /data && chmod 700 /data

COPY pyproject.toml README.md LICENSE /build/
COPY src /build/src
RUN pip install /build && rm -rf /build

USER app
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8765

HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/.well-known/oauth-authorization-server' % os.environ.get('PORT', '8765'), timeout=4)"

ENTRYPOINT ["icloud-remote-mcp"]
CMD ["serve"]

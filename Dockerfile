# redscan — modular offensive web scanner (authorized testing only).
# Base image ships the core scanner; the headless dom-xss engine (Playwright)
# is intentionally left out to keep the image small. See README for that extra.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="redscan" \
      org.opencontainers.image.description="Modular offensive web security scanner for authorized testing." \
      org.opencontainers.image.source="https://github.com/Hubb0x0/redscan"

WORKDIR /app

# Install only what the package needs (layer caching on metadata + sources).
COPY pyproject.toml README.md ./
COPY redscan ./redscan
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 scanner

USER scanner
WORKDIR /home/scanner

# Reports land in the working dir; mount a volume to keep them:
#   docker run --rm -v "$PWD/reports:/home/scanner/reports" redscan \
#     https://your-site.example --i-am-authorized -o reports -f html,json
ENTRYPOINT ["redscan"]
CMD ["--help"]

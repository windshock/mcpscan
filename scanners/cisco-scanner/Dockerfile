FROM python:3.13-slim
WORKDIR /app

RUN pip install --no-cache-dir uv && \
    uv tool install --python 3.13 cisco-ai-mcp-scanner==4.7.7

ENV PATH="/root/.local/bin:${PATH}"

WORKDIR /scan
ENTRYPOINT ["mcp-scanner"]

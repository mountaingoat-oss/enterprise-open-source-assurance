FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ARG SYFT_VERSION=1.57.2
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git maven nodejs npm \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
       | tar -xz -C /usr/local/bin syft
WORKDIR /app
COPY dashboard/worker-requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY scripts /app/scripts
RUN useradd --create-home --uid 10001 worker
USER worker
ENTRYPOINT ["python", "-m", "scripts.remediation.worker"]

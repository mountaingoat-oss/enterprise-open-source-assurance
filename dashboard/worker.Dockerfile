FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ARG SYFT_VERSION=1.57.2
ARG MAVEN_VERSION=3.10.3
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git nodejs npm \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    archive="apache-maven-${MAVEN_VERSION}-bin.tar.gz"; \
    base="https://dlcdn.apache.org/maven/maven-3/${MAVEN_VERSION}/binaries"; \
    curl -fsSL "${base}/${archive}" -o "/tmp/${archive}"; \
    curl -fsSL "${base}/${archive}.sha512" -o "/tmp/${archive}.sha512"; \
    cd /tmp; echo "$(cat "${archive}.sha512")  ${archive}" | sha512sum -c -; \
    tar -xzf "${archive}" -C /opt; \
    ln -s "/opt/apache-maven-${MAVEN_VERSION}/bin/mvn" /usr/local/bin/mvn; \
    mvn -version | grep -F "Apache Maven ${MAVEN_VERSION}"
RUN curl -fsSL "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
    | tar -xz -C /usr/local/bin syft
WORKDIR /app
COPY dashboard/worker-requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY scripts /app/scripts
RUN useradd --create-home --uid 10001 worker
USER worker
ENTRYPOINT ["python", "-m", "scripts.remediation.worker"]
